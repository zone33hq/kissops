#!/bin/sh
# KissOPS CLI installer.
#
#   curl -fsSL __KISSOPS_BASE_URL__/dl/install-cli.sh | sh
#
# Installs a single static binary to ${KISSOPS_INSTALL_DIR:-$HOME/.local/bin}.
# Never uses sudo: a CI runner and a developer's laptop both get a
# user-writable install, and this instance's binary is downloaded and
# checksum-verified before anything is written to disk.
#
# __KISSOPS_BASE_URL__ above is substituted by the server with this
# instance's own public URL — a piped install has no other way to learn it.

set -eu

BASE="__KISSOPS_BASE_URL__"
INSTALL_DIR="${KISSOPS_INSTALL_DIR:-$HOME/.local/bin}"

case "$(uname -s)" in
  Linux) OS=linux ;;
  Darwin) OS=darwin ;;
  *) echo "kissops-cli: unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "kissops-cli: unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

NAME="kissops-cli-${OS}-${ARCH}"
BIN_URL="${BASE}/dl/${NAME}"

echo "KissOPS CLI installer — this will:"
echo "  download  ${BIN_URL}"
echo "  verify    its sha256 against ${BIN_URL}.sha256"
echo "  install   ${INSTALL_DIR}/kissops-cli"
echo

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
cd "${TMP}"

curl -fsSL -o "${NAME}" "${BIN_URL}"
curl -fsSL -o "${NAME}.sha256" "${BIN_URL}.sha256"

# Verify before anything is installed. sha256sum/shasum both read the
# "<hash>  <name>" format this instance serves at <BIN_URL>.sha256.
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c "${NAME}.sha256"
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 -c "${NAME}.sha256"
else
  echo "kissops-cli: neither sha256sum nor shasum is available — cannot verify the download" >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"
chmod +x "${NAME}"
mv "${NAME}" "${INSTALL_DIR}/kissops-cli"

echo
echo "Installed ${INSTALL_DIR}/kissops-cli"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo
    echo "${INSTALL_DIR} is not on your PATH. Add it, e.g.:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
