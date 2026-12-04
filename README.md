# AutoSecOps — Automated Vulnerability Scanning & Remediation Pipeline

AutoSecOps is a closed-loop DevSecOps orchestration pipeline for Ubuntu Server (`22.04` / `24.04` LTS). It automates host auditing (**Lynis**), offline-capable OS CVE scanning (**Trivy**), Python-based triage and Ansible tag selection, lockout-safe **Ansible** remediation (`--check --diff` dry-run + manual approval gate), post-remediation verification, and **Discord/Slack** webhook reporting inside **Jenkins**.

---

## Architecture & Repository Layout

```text
+-----------------------------------------------------------------------------+
|                        control-node (192.168.56.10)                         |
|  Jenkins -> Pre-Scan (SSH+Lynis, Trivy) -> Python Triage -> --check Dry-Run |
|          -> Manual Approval Gate -> Ansible Remediation -> Post-Scan        |
|          -> Python Before/After Diff -> Discord / Slack Webhook Alert       |
+--------------------------------------+--------------------------------------+
                                       |  Key-only SSH (from="192.168.56.10")
                                       |  Private Network: 192.168.56.0/24
                                       v
+-----------------------------------------------------------------------------+
|                        target-web-01 (192.168.56.11)                        |
|  Service user: ansible (locked pw + sudo) | Services: sshd, nginx, ufw, f2b |
+-----------------------------------------------------------------------------+
```

- `ansible.cfg`, `inventory/` — Static inventory and group variables for `control-node` and `target-web-01`.
- `roles/apt_patching/` — Non-interactive APT updates (`force-confdef,force-confold`), `unattended-upgrades`, offline skip option, and `/var/run/reboot-required` notice.
- `roles/ssh_hardening/` — Pre-flight `authorized_keys` assertion, `/etc/ssh/sshd_config.d/00-autosecops.conf` drop-in (overrides `50-cloud-init.conf`), `sshd -t` validation before reload.
- `roles/ufw_firewall/` — Allows SSH (`22/tcp` from `192.168.56.0/24`) **before** setting `default deny incoming` and enabling UFW.
- `roles/fail2ban/` — Deploys `/etc/fail2ban/jail.local` (`backend = systemd`), whitelists `192.168.56.10`, validates with `fail2ban-client -t`.
- `playbooks/` — `site.yml` master playbook (tagged per role) plus standalone role wrappers.
- `scripts/` — `run_scans.sh`, `parse_and_triage.py`, `diff_reports.py`, `notify_webhook.py`.
- `lab_setup/` — `sudoers_ansible` and `make_vulnerable.sh` (offline-safe baseline weakening script).
- `Jenkinsfile` — 8-stage declarative pipeline with manual approval gate and artifact archiving.

---

## 1. VirtualBox VM & Network Setup

Configure **two network adapters** on both `control-node` (2 vCPU / 4 GB RAM) and `target-web-01` (1 vCPU / 1 GB RAM):
1. **Adapter 1 (NAT):** Used for initial package installation and Trivy DB caching (can be disconnected later for offline demos).
2. **Adapter 2 (Host-Only Adapter, `192.168.56.0/24`):** Private management subnet between your host browser, `control-node`, and `target-web-01`.

### Netplan Static IP Configuration

Check interface names with `ip -br link` (typically `enp0s3` for NAT and `enp0s8` for Host-Only). Create `/etc/netplan/01-autosecops-net.yaml` (`sudo chmod 600 /etc/netplan/01-autosecops-net.yaml`):

**On `control-node` (`192.168.56.10`):**
```yaml
network:
  version: 2
  ethernets:
    enp0s8:
      dhcp4: false
      addresses:
        - 192.168.56.10/24
```

**On `target-web-01` (`192.168.56.11`):**
```yaml
network:
  version: 2
  ethernets:
    enp0s8:
      dhcp4: false
      addresses:
        - 192.168.56.11/24
```

Apply on both VMs:
```bash
sudo chmod 600 /etc/netplan/01-autosecops-net.yaml
sudo netplan try
sudo netplan apply
```

### Hostnames & `/etc/hosts`

On `control-node`:
```bash
sudo hostnamectl set-hostname control-node
```
On `target-web-01`:
```bash
sudo hostnamectl set-hostname target-web-01
```

Append to `/etc/hosts` on **both VMs**:
```text
192.168.56.10   control-node
192.168.56.11   target-web-01
192.168.56.12   target-db-01
```

---

## 2. Target Node (`target-web-01`) Provisioning

### Install Required Packages
```bash
sudo apt-get update
sudo apt-get install -y openssh-server lynis nginx python3 ufw fail2ban python3-systemd unattended-upgrades
```

### Create the `ansible` Service Account & Restricted `sudoers`
```bash
sudo useradd -m -s /bin/bash ansible
sudo mkdir -p /home/ansible/.ssh
sudo chmod 700 /home/ansible/.ssh
sudo chown -R ansible:ansible /home/ansible/.ssh
```

Install the hardened `sudoers` policy from `lab_setup/sudoers_ansible`:
```bash
sudo install -m 0440 -o root -g root lab_setup/sudoers_ansible /etc/sudoers.d/ansible
sudo visudo -cf /etc/sudoers.d/ansible
```

> **Security Model (`sudoers_ansible`):** Ansible `become` executes modules via `/bin/sh -c '<python_wrapper>'`, so `lab_setup/sudoers_ansible` configures `Defaults:ansible !requiretty`, `Defaults:ansible logfile="/var/log/sudo-ansible.log"`, and `ansible ALL=(ALL) NOPASSWD: ALL`. This is strictly paired with a **locked password** (`sudo passwd -l ansible`) and **source-IP-restricted SSH keys** (`from="192.168.56.10"`).

---

## 3. Control Node (`control-node`) Provisioning

### Install Ansible, Python Dependencies, Trivy & Jenkins
```bash
sudo apt-get update
sudo apt-get install -y software-properties-common python3-venv python3-pip ansible-core curl gnupg fontconfig openjdk-17-jre

# Install community.general collection for UFW module
ansible-galaxy collection install community.general

# Install Trivy (official Aqua repository)
curl -fsSL https://aquasecurity.github.io/trivy-repo/deb/public.key | sudo gpg --dearmor -o /usr/share/keyrings/trivy.gpg
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install -y trivy

# Pre-cache Trivy vulnerability DB for 100% offline viva scanning
trivy image --download-db-only

# Install Jenkins LTS
curl -fsSL https://pkg.jenkins.io/debian-stable/jenkins.io-2023.key | sudo tee /usr/share/keyrings/jenkins-keyring.asc >/dev/null
echo "deb [signed-by=/usr/share/keyrings/jenkins-keyring.asc] https://pkg.jenkins.io/debian-stable binary/" | sudo tee /etc/apt/sources.list.d/jenkins.list
sudo apt-get update && sudo apt-get install -y jenkins
sudo systemctl enable --now jenkins
```

### Set Up Python Virtual Environment
Inside the repository directory (e.g., `/opt/autosecops`):
```bash
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r scripts/requirements.txt
```

### SSH Keypair & Source-Restricted `authorized_keys`
1. Generate a dedicated Ed25519 key on `control-node`:
   ```bash
   ssh-keygen -t ed25519 -C "autosecops-jenkins@control-node" -f ~/.ssh/autosecops_ed25519 -N ""
   ```
2. Copy the public key into `/home/ansible/.ssh/authorized_keys` on `target-web-01` and **prefix it with `from="192.168.56.10"`**:
   ```text
   from="192.168.56.10",no-port-forwarding,no-X11-forwarding,no-agent-forwarding ssh-ed25519 AAAA... autosecops-jenkins@control-node
   ```
3. Set permissions and lock the `ansible` password on `target-web-01`:
   ```bash
   sudo chmod 700 /home/ansible/.ssh
   sudo chmod 600 /home/ansible/.ssh/authorized_keys
   sudo chown -R ansible:ansible /home/ansible/.ssh
   sudo passwd -l ansible
   ```

---

## 4. Jenkins User Verification & Credentials Setup

Because `ansible.cfg` enforces `host_key_checking = True` and the `Jenkinsfile` uses `sshagent(...)`, complete these exact steps for the `jenkins` system user on `control-node`:

### 4.1 Install Required Jenkins Plugin
In Jenkins UI (**Manage Jenkins -> Plugins -> Available plugins**):
- Install **SSH Agent Plugin** (`ssh-agent`) — required by the `sshagent(credentials: ['autosecops-ansible-ssh'])` blocks in `Jenkinsfile`.

### 4.2 Add Jenkins Credentials
In **Manage Jenkins -> Credentials -> System -> Global credentials**:
1. **`autosecops-ansible-ssh`**
   - Kind: **SSH Username with private key**
   - ID: `autosecops-ansible-ssh`
   - Username: `ansible`
   - Private Key: Paste contents of `~/.ssh/autosecops_ed25519`
2. **`autosecops-webhook-url`** *(optional for offline demos)*
   - Kind: **Secret text**
   - ID: `autosecops-webhook-url`
   - Secret: Your Discord (`https://discord.com/api/webhooks/...`) or Slack (`https://hooks.slack.com/services/...`) webhook URL

### 4.3 Pre-Seed `known_hosts` for the `jenkins` User & Cache Trivy DB for `jenkins`
Run these commands on `control-node` so the `jenkins` user trusts `target-web-01`'s SSH host key and has access to the offline Trivy DB:
```bash
sudo -u jenkins mkdir -p /var/lib/jenkins/.ssh
sudo -u jenkins chmod 700 /var/lib/jenkins/.ssh
sudo -u jenkins ssh-keyscan -H 192.168.56.11 target-web-01 | sudo -u jenkins tee -a /var/lib/jenkins/.ssh/known_hosts >/dev/null
sudo -u jenkins chmod 600 /var/lib/jenkins/.ssh/known_hosts

# Also pre-download Trivy DB as the jenkins user so offline scans work inside Jenkins jobs
sudo -u jenkins trivy image --download-db-only
```

### 4.4 Verify Ansible Connectivity as `jenkins`
Before launching the first Jenkins build, verify key-based SSH + Ansible execution as the `jenkins` user:
```bash
sudo -u jenkins ansible all -m ping --private-key /path/to/autosecops_ed25519
```
*(Or copy `autosecops_ed25519` temporarily only for manual CLI test if not using Jenkins UI, then rely on Jenkins Credentials Manager for pipeline runs. Expected output: `target-web-01 | SUCCESS => {"ping": "pong"}` and `control-node | SUCCESS => {"ping": "pong"}`.)*

---

## 5. Vulnerable Baseline & Snapshot Workflow

### 5.1 Create the Intentionally Weak Target Baseline
On `target-web-01`, run `lab_setup/make_vulnerable.sh` **after** verifying SSH key access works:
```bash
sudo bash lab_setup/make_vulnerable.sh
```
This safely weakens SSH (`PermitRootLogin yes`, `PasswordAuthentication yes`, `X11Forwarding yes`, `MaxAuthTries 6`), disables/resets UFW, stops/disables `fail2ban` and removes `/etc/fail2ban/jail.local` (**without** `apt-get remove`, keeping `fail2ban` 100% offline-ready), and disables `unattended-upgrades`.

Verify the baseline score:
```bash
sudo lynis audit system --quick
```

### 5.2 VirtualBox Snapshot Commands (Windows Host)
Capture clean baseline snapshots before your demo:
- `control-node`: snapshot **`control-ready-v1`**
- `target-web-01`: snapshot **`target-vulnerable-baseline`**

Reset `target-web-01` in ~10 seconds between runs from PowerShell:
```powershell
VBoxManage controlvm "target-web-01" poweroff
VBoxManage snapshot "target-web-01" restore "target-vulnerable-baseline"
VBoxManage startvm "target-web-01" --type headless
```

---

## 6. Verification Tests & 3-Minute Viva Demo Script

### Pre-Viva Checks
1. **Idempotency Test:** Run `ansible-playbook playbooks/site.yml` twice back-to-back; confirm the second run reports `changed=0` across all 4 roles.
2. **Lockout Safety Test:** Confirm `ssh ansible@192.168.56.11` succeeds after hardening while `ssh root@192.168.56.11` and password logins are rejected.
3. **Firewall Check:** Run `sudo ufw status verbose` on `target-web-01` — confirm `Status: active`, `Default: deny (incoming)`, and only `22/tcp` (from `192.168.56.0/24`), `80/tcp`, and `443/tcp` allowed.
4. **Offline Demo Mode:** When Adapter 1 (NAT) is disconnected, run the Jenkins job with parameter `OFFLINE_MODE=true`.

### 3-Minute Live Viva Demo Script
1. **Show Weak Baseline (30s):** SSH to `target-web-01` (`ssh ansible@192.168.56.11`) and show `sudo ufw status` (`inactive`), `sudo sshd -T | grep -E 'permitrootlogin|passwordauthentication'` (`yes`), and `sudo systemctl status fail2ban` (`inactive`).
2. **Trigger Pipeline & Inspect Triage/Dry-Run (60s):** Open `http://192.168.56.10:8080`, click **Build with Parameters** -> **Build**, and walk through **Pre-Scan -> Python Triage (`remediation_plan.json`) -> Ansible `--check --diff` Dry-Run**.
3. **Approve & Remediate (60s):** Click **Approve Remediation** at Stage 5 and watch Ansible execute the selected tags live.
4. **Verify Closed-Loop Results (30s):** Show Stage 8's **Before vs. After** diff (`hardening_index_after > hardening_index_before`, zero CVE regression), confirm `sudo ufw status` is now active on `target-web-01`, and display the archived reports + Discord/Slack card (or `webhook_payload.json`).
