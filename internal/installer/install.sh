#!/usr/bin/env bash
# KissOPS Vitals Agent installer.
#
#   curl -fsSL https://your-kissops-host/dl/install-agent.sh -o install-agent.sh
#   sha256sum -c <(curl -fsSL https://your-kissops-host/dl/install-agent.sh.sha256)
#   KISSOPS_INGEST_URL=https://your-kissops-host \
#   KISSOPS_INGEST_TOKEN=tok_xxx sudo -E bash install-agent.sh
#
# Or, if you are happy to pipe (the binary it downloads is checksum-verified
# either way):
#
#   curl -fsSL https://your-kissops-host/dl/install-agent.sh | \
#     KISSOPS_INGEST_URL=... KISSOPS_INGEST_TOKEN=... sudo -E bash
#
# Idempotent: re-running upgrades the binary and keeps your existing
# /etc/kissops-agent.env and persisted agent_id.
#
# Uninstall:  sudo bash install-agent.sh --uninstall

set -euo pipefail

INSTALL_DIR="/usr/local/bin"
ENV_FILE="/etc/kissops-agent.env"
UNIT_FILE="/etc/systemd/system/kissops-agent.service"
STATE_DIR="/var/lib/kissops-agent"

# --- uninstall ---------------------------------------------------------------
if [[ "${1:-}" == "--uninstall" ]]; then
  echo "Removing the KissOPS agent:"
  echo "  stop + disable kissops-agent.service"
  systemctl disable --now kissops-agent.service 2>/dev/null || true
  for f in "${UNIT_FILE}" "${INSTALL_DIR}/kissops-agent"; do
    echo "  rm ${f}"; rm -f "${f}"
  done
  systemctl daemon-reload
  echo "  rm -rf ${STATE_DIR}"; rm -rf "${STATE_DIR}"
  echo "Left in place: ${ENV_FILE} (it holds your token — delete it yourself)."
  exit 0
fi

# Input first, privilege second: a first run with both a missing token and an
# http:// URL should report both, not reveal them one sudo at a time.
INGEST_URL="${KISSOPS_INGEST_URL:-}"
INGEST_TOKEN="${KISSOPS_INGEST_TOKEN:-}"
if [[ -z "${INGEST_URL}" || -z "${INGEST_TOKEN}" ]]; then
  echo "KISSOPS_INGEST_URL and KISSOPS_INGEST_TOKEN must be set." >&2
  echo "Both are on your project's Hosts page." >&2
  exit 1
fi
if [[ "${INGEST_URL}" == http://* ]]; then
  if [[ "${KISSOPS_ALLOW_INSECURE:-}" == "1" ]]; then
    echo "WARNING: sending the ingest token over plain HTTP to ${INGEST_URL}." >&2
    echo "         Acceptable on a trusted private network, nowhere else." >&2
  else
    echo "Refusing to send an ingest token over plain HTTP: ${INGEST_URL}" >&2
    echo "Use https://, or set KISSOPS_ALLOW_INSECURE=1 for a private network." >&2
    exit 1
  fi
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "kissops-agent: must run as root (sudo)." >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

BASE="${INGEST_URL%/}"
BIN_URL="${KISSOPS_BIN_URL:-${BASE}/dl/kissops-agent-linux-${ARCH}}"

echo "KissOPS agent installer — this will:"
echo "  download  ${BIN_URL}"
echo "  verify    its sha256 against ${BIN_URL}.sha256"
echo "  install   ${INSTALL_DIR}/kissops-agent"
echo "  write     ${ENV_FILE} (0600) and ${UNIT_FILE}"
echo "  enable    kissops-agent.service"
echo

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

curl -fsSL -o "${TMP}/kissops-agent" "${BIN_URL}"

# Verify before anything is installed. A checksum served from the same host is
# no defence against that host being hostile — it defends against a corrupted
# download and a tampered mirror, which are the failures that actually happen.
if curl -fsSL -o "${TMP}/sha256" "${BIN_URL}.sha256" 2>/dev/null; then
  EXPECTED="$(tr -d '[:space:]' < "${TMP}/sha256" | cut -c1-64)"
  ACTUAL="$( { sha256sum "${TMP}/kissops-agent" 2>/dev/null || shasum -a 256 "${TMP}/kissops-agent"; } | cut -d' ' -f1)"
  if [[ "${EXPECTED}" != "${ACTUAL}" ]]; then
    echo "checksum mismatch — refusing to install" >&2
    echo "  expected ${EXPECTED}" >&2
    echo "  got      ${ACTUAL}" >&2
    exit 1
  fi
  echo "checksum ok (${ACTUAL})"
else
  echo "WARNING: no checksum published at ${BIN_URL}.sha256 — installing unverified." >&2
fi

install -m 0755 "${TMP}/kissops-agent" "${INSTALL_DIR}/kissops-agent"
mkdir -p "${STATE_DIR}"; chmod 0700 "${STATE_DIR}"

if [[ ! -f "${ENV_FILE}" ]]; then
  cat > "${ENV_FILE}" <<EOF
KISSOPS_INGEST_URL=${INGEST_URL}
KISSOPS_INGEST_TOKEN=${INGEST_TOKEN}
# Uncomment to disable the apt/yum update check on sensitive hosts:
# KISSOPS_DISABLE_UPDATES_CHECK=1
EOF
  chmod 0600 "${ENV_FILE}"
  echo "wrote ${ENV_FILE}"
else
  echo "kept existing ${ENV_FILE}"
fi

# The agent runs as root because host metrics come from /proc and the Docker
# socket. Everything systemd can take away from it, it does.
cat > "${UNIT_FILE}" <<'EOF'
[Unit]
Description=KissOPS Vitals Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
EnvironmentFile=/etc/kissops-agent.env
ExecStart=/usr/local/bin/kissops-agent
Restart=on-failure
RestartSec=10s
StateDirectory=kissops-agent
MemoryMax=64M
ProtectSystem=strict
ReadWritePaths=/var/lib/kissops-agent
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now kissops-agent.service

echo
echo "Installed. First metrics arrive within 60 seconds; the Hosts page will"
echo "show this machine once they do."
echo "  logs:      journalctl -u kissops-agent -f"
echo "  uninstall: sudo bash install-agent.sh --uninstall"
