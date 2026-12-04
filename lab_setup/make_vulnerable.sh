#!/usr/bin/env bash
# ==============================================================================
# AutoSecOps — Controlled Baseline Weakening Script (make_vulnerable.sh)
# Target: target-web-01 (Ubuntu 22.04 / 24.04 LTS)
#
# Purpose:
#   Places target-web-01 into an intentionally weak, pre-remediation baseline
#   for lab testing and live viva demonstrations WITHOUT breaking Ansible SSH
#   access and WITHOUT removing offline-cached packages like fail2ban.
#
# Safety Guarantees:
#   - NEVER modifies or removes /home/ansible/.ssh/authorized_keys
#   - NEVER modifies /etc/sudoers.d/ansible
#   - Keeps PubkeyAuthentication yes so Ansible control remains intact
#   - Stops/disables fail2ban & removes jail.local instead of apt-get remove
#     so the fail2ban Ansible role works 100% offline during viva demos
# ==============================================================================

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] This script must be run as root (e.g., sudo bash $0)." >&2
  exit 1
fi

ANSIBLE_AUTH_KEYS="/home/ansible/.ssh/authorized_keys"
SSHD_MAIN="/etc/ssh/sshd_config"
SSHD_BACKUP="/etc/ssh/sshd_config.autosecops.bak"
SSHD_DROPIN_NEW="/etc/ssh/sshd_config.d/00-autosecops.conf"
SSHD_DROPIN_ALT="/etc/ssh/sshd_config.d/00-autosecops-hardening.conf"

echo "[1/5] Checking Ansible SSH key safety..."
if [[ ! -s "${ANSIBLE_AUTH_KEYS}" ]]; then
  echo "[ERROR] ${ANSIBLE_AUTH_KEYS} is missing or empty." >&2
  echo "        Refusing to weaken SSH config because control-node could be locked out." >&2
  exit 1
fi
echo "      Verified ${ANSIBLE_AUTH_KEYS} exists and is non-empty."

echo "[2/5] Weakening OpenSSH configuration (preserving PubkeyAuthentication)..."
if [[ ! -f "${SSHD_BACKUP}" ]]; then
  cp -a "${SSHD_MAIN}" "${SSHD_BACKUP}"
  echo "      Saved original sshd_config backup to ${SSHD_BACKUP}"
fi

rm -f "${SSHD_DROPIN_NEW}" "${SSHD_DROPIN_ALT}"

# Helper to replace or append an sshd_config directive cleanly
set_sshd_option() {
  local key="$1"
  local value="$2"
  if grep -qiE "^[[:space:]]*#?[[:space:]]*${key}[[:space:]]+" "${SSHD_MAIN}"; then
    sed -i -E "s|^[[:space:]]*#?[[:space:]]*${key}[[:space:]]+.*|${key} ${value}|I" "${SSHD_MAIN}"
  else
    printf '\n%s %s\n' "${key}" "${value}" >> "${SSHD_MAIN}"
  fi
}

set_sshd_option "PermitRootLogin" "yes"
set_sshd_option "PasswordAuthentication" "yes"
set_sshd_option "PubkeyAuthentication" "yes"
set_sshd_option "X11Forwarding" "yes"
set_sshd_option "MaxAuthTries" "6"

# Remove any AllowUsers restriction if previously written directly into sshd_config
sed -i -E "/^[[:space:]]*AllowUsers[[:space:]]+/Id" "${SSHD_MAIN}"

# Validate sshd configuration before reloading
/usr/sbin/sshd -t
if systemctl list-unit-files | grep -q '^ssh\.service'; then
  systemctl reload ssh
elif systemctl list-unit-files | grep -q '^sshd\.service'; then
  systemctl reload sshd
fi
echo "      OpenSSH set to intentionally weak baseline (PubkeyAuthentication preserved)."

echo "[3/5] Disabling and resetting UFW firewall..."
if command -v ufw >/dev/null 2>&1; then
  ufw --force disable || true
  ufw --force reset || true
  echo "      UFW disabled and reset."
else
  echo "      UFW not installed (skipping reset)."
fi

echo "[4/5] Disabling Fail2Ban (offline-safe: package retained)..."
if systemctl list-unit-files | grep -q '^fail2ban\.service'; then
  systemctl disable --now fail2ban || true
fi
rm -f /etc/fail2ban/jail.local
echo "      fail2ban stopped/disabled and /etc/fail2ban/jail.local removed."

echo "[5/5] Disabling unattended-upgrades periodic config..."
if systemctl list-unit-files | grep -q '^unattended-upgrades\.service'; then
  systemctl disable --now unattended-upgrades || true
fi
if [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]]; then
  cat <<'EOF' > /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "0";
EOF
fi
echo "      unattended-upgrades disabled."

echo ""
echo "=============================================================================="
echo " Baseline Weakening Complete on $(hostname)"
echo "=============================================================================="
echo " - SSH Keys intact : ${ANSIBLE_AUTH_KEYS}"
echo " - Effective SSH   : $(/usr/sbin/sshd -T | grep -E '^(permitrootlogin|passwordauthentication|x11forwarding|maxauthtries) ' | tr '\n' ' ')"
echo " - UFW Status      : $(ufw status 2>/dev/null | head -n 1 || echo 'not installed')"
echo " - Fail2Ban Active : $(systemctl is-active fail2ban 2>/dev/null || echo 'inactive')"
echo "=============================================================================="
echo " Next: Run 'sudo lynis audit system --quick' to verify baseline score,"
echo "       then take VM snapshot 'target-vulnerable-baseline'."
