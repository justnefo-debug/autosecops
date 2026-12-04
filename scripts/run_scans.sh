#!/usr/bin/env bash
# ==============================================================================
# AutoSecOps — Agentless Vulnerability & Compliance Scanner (run_scans.sh)
#
# Executes on control-node:
#   1. Runs Lynis security audit on target host over SSH and fetches lynis-report.dat
#   2. Captures lightweight target service state (host-facts.json)
#   3. Stages /etc/os-release and /var/lib/dpkg/status into a local temp rootfs
#   4. Runs Trivy rootfs offline CVE scan against the staged metadata
#
# Usage:
#   ./scripts/run_scans.sh <before|after> [target_host] [ssh_user] [report_root]
# ==============================================================================

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <before|after> [target_host] [ssh_user] [report_root]" >&2
  exit 1
fi

PHASE="$1"
if [[ "${PHASE}" != "before" && "${PHASE}" != "after" ]]; then
  echo "[ERROR] Invalid phase '${PHASE}'. Expected 'before' or 'after'." >&2
  exit 1
fi

TARGET_HOST="${2:-${TARGET_HOST:-192.168.56.11}}"
SSH_USER="${3:-${SSH_USER:-ansible}}"
REPORT_ROOT="${4:-${REPORT_ROOT:-reports/${BUILD_NUMBER:-manual}}}"
OUT_DIR="${REPORT_ROOT}/${PHASE}"

SSH_OPTS=(
  -o BatchMode=yes
  -o ConnectTimeout=15
  -o StrictHostKeyChecking=yes
)

STAGING_DIR="$(mktemp -d -t autosecops-trivy-XXXXXX)"
cleanup() {
  rm -rf "${STAGING_DIR}"
}
trap cleanup EXIT

mkdir -p "${OUT_DIR}"
mkdir -p "${STAGING_DIR}/etc" "${STAGING_DIR}/var/lib/dpkg"

echo "=============================================================================="
echo " AutoSecOps Scan Phase: ${PHASE^^}"
echo " Target Host : ${SSH_USER}@${TARGET_HOST}"
echo " Output Dir  : ${OUT_DIR}"
echo "=============================================================================="

# 1. Verify required tools on control-node
if ! command -v trivy >/dev/null 2>&1; then
  echo "[ERROR] 'trivy' binary not found on control-node." >&2
  exit 1
fi

# 2. Execute Lynis audit remotely via SSH
echo "[1/4] Running Lynis system audit on ${TARGET_HOST}..."
ssh "${SSH_OPTS[@]}" "${SSH_USER}@${TARGET_HOST}" \
  "sudo lynis audit system --quick --quiet --no-colors" >/dev/null

echo "[2/4] Fetching /var/log/lynis-report.dat..."
ssh "${SSH_OPTS[@]}" "${SSH_USER}@${TARGET_HOST}" \
  "sudo cat /var/log/lynis-report.dat" > "${OUT_DIR}/lynis-report.dat"

if [[ ! -s "${OUT_DIR}/lynis-report.dat" ]]; then
  echo "[ERROR] Fetched lynis-report.dat is empty." >&2
  exit 1
fi
echo "      Saved ${OUT_DIR}/lynis-report.dat ($(wc -l < "${OUT_DIR}/lynis-report.dat") lines)"

# 3. Capture supplemental host service & SSH effective facts (lightweight JSON)
echo "[3/4] Collecting target service & SSH effective facts..."
ssh "${SSH_OPTS[@]}" "${SSH_USER}@${TARGET_HOST}" bash -s <<'REMOTE_EOF' > "${OUT_DIR}/host-facts.json"
set -euo pipefail
UFW_ACTIVE="false"
if command -v ufw >/dev/null 2>&1 && sudo ufw status 2>/dev/null | grep -qi "^Status: active"; then
  UFW_ACTIVE="true"
fi

F2B_ACTIVE="false"
if systemctl is-active --quiet fail2ban 2>/dev/null; then
  F2B_ACTIVE="true"
fi

SSHD_DUMP="$(sudo /usr/sbin/sshd -T 2>/dev/null || true)"
PERMIT_ROOT="$(echo "${SSHD_DUMP}" | awk '/^permitrootlogin / {print $2; exit}')"
PASS_AUTH="$(echo "${SSHD_DUMP}" | awk '/^passwordauthentication / {print $2; exit}')"
X11_FWD="$(echo "${SSHD_DUMP}" | awk '/^x11forwarding / {print $2; exit}')"

cat <<JSON
{
  "ufw_active": ${UFW_ACTIVE},
  "fail2ban_active": ${F2B_ACTIVE},
  "permit_root_login": "${PERMIT_ROOT:-unknown}",
  "password_authentication": "${PASS_AUTH:-unknown}",
  "x11_forwarding": "${X11_FWD:-unknown}"
}
JSON
REMOTE_EOF

# 4. Stage dpkg metadata locally & run Trivy offline rootfs scan
echo "[4/4] Staging OS package metadata for offline Trivy scan..."
ssh "${SSH_OPTS[@]}" "${SSH_USER}@${TARGET_HOST}" "cat /etc/os-release" > "${STAGING_DIR}/etc/os-release"
ssh "${SSH_OPTS[@]}" "${SSH_USER}@${TARGET_HOST}" "cat /var/lib/dpkg/status" > "${STAGING_DIR}/var/lib/dpkg/status"

if [[ ! -s "${STAGING_DIR}/var/lib/dpkg/status" ]]; then
  echo "[ERROR] Failed to stage /var/lib/dpkg/status from ${TARGET_HOST}." >&2
  exit 1
fi

trivy rootfs \
  --scanners vuln \
  --offline-scan \
  --skip-db-update \
  --quiet \
  --format json \
  --output "${OUT_DIR}/trivy-report.json" \
  "${STAGING_DIR}"

if [[ ! -s "${OUT_DIR}/trivy-report.json" ]]; then
  echo "[ERROR] Trivy failed to produce ${OUT_DIR}/trivy-report.json." >&2
  exit 1
fi

echo "      Saved ${OUT_DIR}/trivy-report.json"
echo "[DONE] Scan phase '${PHASE}' completed successfully."
