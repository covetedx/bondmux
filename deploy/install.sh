#!/usr/bin/env bash
set -euo pipefail

REPO="${BONDMUX_REPO:-covetedx/bondmux}"
LISTEN_ADDR="${BONDMUX_LISTEN:-0.0.0.0:10550}"
PUBLIC_HOST="${BONDMUX_PUBLIC_HOST:-}"
FROM_RELEASE=0

for arg in "$@"; do
  case "$arg" in
    --from-release) FROM_RELEASE=1 ;;
    --public-host=*) PUBLIC_HOST="${arg#*=}" ;;
    --listen=*) LISTEN_ADDR="${arg#*=}" ;;
    -h|--help)
      echo "Usage: bash install.sh [--from-release] [--public-host=IP_OR_DOMAIN] [--listen=0.0.0.0:10550]"
      exit 0
      ;;
  esac
done

case "${PUBLIC_HOST}" in
  YOUR_SERVER_IP|"<YOUR_SERVER_IP>"|SUNUCU_IP|"<SUNUCU_IP>")
    echo "[ERROR] Replace ${PUBLIC_HOST} with your real VPS public IP address or domain." >&2
    exit 1
    ;;
esac

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)
    ARCH="amd64"
    GO_SHA256="68097bd680839cbc9d464a0edce4f7c333975e27a90246890e9f1078c7e702ad"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    GO_SHA256="756274ea4b68fa5535eb9fe2559889287d725a8da63c6aae4d5f23778c229f4b"
    ;;
  *) echo "[ERROR] Unsupported CPU architecture: $ARCH_RAW" >&2; exit 1 ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd || true)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

install_from_source() {
  echo "[1/4] Building bondmux-server from local source ($ARCH)..."
  GO_BIN="$(command -v go || true)"
  if [ -z "$GO_BIN" ]; then
    GO_VER="1.24.2"
    echo "      Go not found; downloading and verifying temporary Go $GO_VER toolchain..."
    curl -fsSL "https://go.dev/dl/go${GO_VER}.linux-${ARCH}.tar.gz" -o "$TMP_DIR/go.tgz"
    echo "${GO_SHA256}  $TMP_DIR/go.tgz" | sha256sum -c -
    tar -xzf "$TMP_DIR/go.tgz" -C "$TMP_DIR"
    GO_BIN="$TMP_DIR/go/bin/go"
  fi
  (cd "$REPO_ROOT" && CGO_ENABLED=0 "$GO_BIN" build -trimpath -ldflags="-s -w" -o "$TMP_DIR/bondmux-server" ./cmd/bondmux-server)
  sudo install -m 0755 "$TMP_DIR/bondmux-server" /usr/local/bin/bondmux-server
}

install_from_release() {
  echo "[1/4] Downloading latest verified release from github.com/$REPO ($ARCH)..."
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  if [ -z "$TAG" ]; then
    echo "[ERROR] Could not resolve latest release tag for $REPO. Clone the repo and run without --from-release." >&2
    exit 1
  fi
  ARCHIVE="bondmux_${TAG}_linux_${ARCH}.tar.gz"
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
  curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "$TMP_DIR/${ARCHIVE}"
  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"
  (cd "$TMP_DIR" && grep " ${ARCHIVE}\$" SHA256SUMS.txt | sha256sum -c -)
  tar -xzf "$TMP_DIR/${ARCHIVE}" -C "$TMP_DIR"
  sudo install -m 0755 "$TMP_DIR/bondmux-server" /usr/local/bin/bondmux-server
}

if [ "$FROM_RELEASE" -eq 0 ] && [ -f "$REPO_ROOT/go.mod" ] && [ -d "$REPO_ROOT/cmd/bondmux-server" ]; then
  install_from_source
else
  install_from_release
fi

echo "[2/4] Applying Linux TCP BBR + fq + 16 MB socket buffers..."
sudo modprobe tcp_bbr 2>/dev/null || true
cat <<'SYSCTL' | sudo tee /etc/sysctl.d/99-bondmux-bbr.conf >/dev/null
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 262144 16777216
net.ipv4.tcp_wmem = 4096 262144 16777216
net.ipv4.tcp_slow_start_after_idle = 0
SYSCTL
sudo sysctl --system >/dev/null 2>&1 || true

echo "[3/4] Initializing unprivileged user, config, and systemd service ($LISTEN_ADDR)..."
id -u bondmux >/dev/null 2>&1 || sudo useradd -r -s /usr/sbin/nologin -d /etc/bondmux -M bondmux
sudo mkdir -p /etc/bondmux
sudo chmod 700 /etc/bondmux
if [ -n "$PUBLIC_HOST" ]; then
  CLIENT_URI="$(sudo /usr/local/bin/bondmux-server -config /etc/bondmux/server.json -listen "${LISTEN_ADDR}" -print-uri -public-host "$PUBLIC_HOST")"
else
  CLIENT_URI="$(sudo /usr/local/bin/bondmux-server -config /etc/bondmux/server.json -listen "${LISTEN_ADDR}" -print-uri)"
fi
sudo chown -R bondmux:bondmux /etc/bondmux
sudo chmod 700 /etc/bondmux
cat <<UNIT | sudo tee /etc/systemd/system/bondmux-server.service >/dev/null
[Unit]
Description=BondMux Multi-Path Stream Bonding Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bondmux
Group=bondmux
WorkingDirectory=/etc/bondmux
ExecStart=/usr/local/bin/bondmux-server -config /etc/bondmux/server.json -listen ${LISTEN_ADDR}
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/etc/bondmux
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now bondmux-server.service

echo "[4/4] Done!"
PORT="${LISTEN_ADDR##*:}"
echo ""
echo "Client connection link (paste into BondMux Web UI or pass to -uri):"
echo "$CLIENT_URI"
echo ""
echo "Reminder: open TCP port ${PORT} in your VPS firewall / cloud security group."
