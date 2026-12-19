# BondMux

User-space TCP stream bonder written in Go (standard library only). Combines two or more internet connections (Wi-Fi + USB tethering, Wi-Fi + Ethernet, dual ISP, or physical links plus local SOCKS5 tunnels) into a single local HTTP/HTTPS and SOCKS5 proxy without TUN drivers or OS routing changes.

Turkish documentation: [docs/README.tr.md](docs/README.tr.md)

[![CI](https://github.com/covetedx/bondmux/actions/workflows/ci.yml/badge.svg)](https://github.com/covetedx/bondmux/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

![BondMux Web UI](docs/screenshot.png)

## How it works

```text
App / Browser (HTTP :10881, SOCKS5 :10880)
                  |
           bondmux-client (Web UI :10882)
          +-------+-------+
   Direct adapter(s)   Optional local SOCKS5 tunnel(s)
   TLS 1.3 pipes       (Xray / Happ / SSH -D / RDPSafe-VPN)
          +-------+-------+
            bondmux-server (VPS TCP :10550)
                  |
               Internet
```

- Stripes 64 KB chunks across parallel TLS 1.3 pipes per link and reorders them on the receiving side.
- Uses windowed `minRTT` BDP flow control and `TCP_NOTSENT_LOWAT` on Linux so a slower link does not stall faster links.
- Detects dead pipes via read timeout and re-dispatches un-ACKed chunks over surviving links without dropping active TCP streams.
- Binds sockets per interface on Windows (`IP_UNICAST_IF`), Linux (`SO_BINDTODEVICE`), and macOS (`IP_BOUND_IF`).
- Never installs a TUN/TAP driver and never touches the OS routing table (safe over RDP/SSH).
- Enforces TLS 1.3 with SPKI SHA-256 certificate pinning and blocks private/internal SSRF targets on the server.

---

## 1. Server setup (Linux VPS)

You need a Linux VPS with a public IPv4/IPv6 address (or domain) and **TCP port `10550`** open in both the OS firewall and your cloud provider's security group:

```bash
# Example if using ufw
sudo ufw allow 10550/tcp
```

Choose either **Option A (Linux systemd)** or **Option B (Docker Compose)**.

### Option A: Linux systemd installer (recommended)

Downloads the verified release binary (or compiles from source), enables TCP BBR + 16 MB socket buffers, creates an unprivileged `bondmux` systemd service, generates `/etc/bondmux/server.json` (random token + TLS 1.3 pin), and prints your client connection URI:

```bash
git clone https://github.com/covetedx/bondmux.git
cd bondmux
./deploy/install.sh --from-release --public-host=YOUR_SERVER_IP
```

> Omit `--from-release` to compile from source instead. You can also change the listening port with `--listen=0.0.0.0:PORT` (remember to open that TCP port in your firewall).

Useful server commands after installation:

```bash
# Print your bondmux:// connection URI again anytime
sudo -u bondmux /usr/local/bin/bondmux-server -config /etc/bondmux/server.json -print-uri -public-host YOUR_SERVER_IP

# Check service status and logs
sudo systemctl status bondmux-server
sudo journalctl -u bondmux-server -f
```

### Option B: Docker Compose

```bash
git clone https://github.com/covetedx/bondmux.git
cd bondmux
docker compose up -d
docker compose exec bondmux bondmux-server -config /data/server.json -print-uri -public-host YOUR_SERVER_IP
```

Enabling TCP BBR on the Docker host is recommended for higher throughput:

```bash
sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr
```

At the end of either option you will have a single connection URI:

```text
bondmux://<TOKEN>@YOUR_SERVER_IP:10550?pin=<SHA256_PIN>
```

---

## 2. Client setup (Windows, Linux, macOS)

Download the archive for your OS from [Releases](https://github.com/covetedx/bondmux/releases) and extract `bondmux-client`, or build from source:

```bash
go build -o bondmux-client ./cmd/bondmux-client
```

### Scenario A: Standard Multi-WAN (Web UI)

Use this when you have two or more direct internet connections on your computer (for example Wi-Fi + USB phone tethering, or Wi-Fi + Ethernet).

1. Run `bondmux-client` with no arguments (on Windows, double-click `bondmux-client.exe`).
2. The Web Control Panel opens at `http://127.0.0.1:10882/`.
3. Paste your `bondmux://...` URI into **Server URI**.
4. Choose how links are selected:
   - **Auto-detect adapters ON (default):** automatically uses all active Wi-Fi, Ethernet, and USB tethering adapters and reacts live when you plug/unplug a phone or cable.
   - **Auto-detect adapters OFF:** manually check only the specific adapters you want to bond.
5. Click **Save** (to store `client.json` without connecting yet) or **Connect** (to save and connect immediately).
   - While connected, any change lights up **Apply & Reconnect** so you can update adapters, pipes, or SOCKS5 links in one click.
6. Point your browser, download manager, or CLI tool (e.g. `rclone`, `curl`, `yt-dlp`) to:
   - HTTP / HTTPS proxy: `127.0.0.1:10881`
   - SOCKS5 proxy: `127.0.0.1:10880`
   - On Windows, you can also toggle **System Proxy** in the top-right header (automatically restored on exit).

### Scenario B: Hybrid Mode (Physical Adapter + External SOCKS5 Tunnel)

Use this when one of your links must travel through an existing local SOCKS5 proxy — for example **Xray / V2Ray**, **Happ**, **SSH `-D`**, or **RDPSafe-VPN** — and you want to bond it alongside a direct Wi-Fi or Ethernet connection.

1. Start your external tunnel tool so it listens on a local SOCKS5 port (for example `127.0.0.1:10808` or `127.0.0.1:20802`).
2. Open the BondMux Web Control Panel (`http://127.0.0.1:10882/`) and paste your `bondmux://...` URI (if not already saved).
3. Under **External SOCKS5 links**, click **+ Add SOCKS5** and fill in:
   - **Name:** label shown on the status card (e.g. `Xray-Mobile` or `SSH-Link`).
   - **SOCKS5:** local proxy address (e.g. `127.0.0.1:20802`). A green **Listening** badge confirms the local port is reachable; **Port closed** means your tunnel app is not running yet.
   - **Optional server via tunnel:** leave blank to connect to your normal `Server` address through the SOCKS5 proxy, or set `127.0.0.1:10550` if the SOCKS5 tunnel already exits on the same VPS running `bondmux-server`.
4. If one physical adapter is exclusively carrying that SOCKS5 tunnel and you do not want BondMux to dial it directly as well, turn **Auto-detect adapters OFF** and check only the direct adapter(s) (e.g. `Wi-Fi`).
5. Click **Save** / **Connect** (or **Apply & Reconnect**).
   - Each SOCKS5 link has its own **Enabled** checkbox so you can temporarily pause it without deleting its configuration.
   - Every configured link has its own status card on the right panel showing active pipes, live Mbps, RTT, and per-link errors if a tunnel is offline.

### CLI & Config file mode

```bash
# Auto-detect active interfaces (with hot-plug)
./bondmux-client -uri "bondmux://TOKEN@YOUR_SERVER_IP:10550?pin=PIN" -auto

# Windows with automatic System Proxy (restored on exit)
bondmux-client.exe -uri "bondmux://TOKEN@YOUR_SERVER_IP:10550?pin=PIN" -auto -system-proxy

# Explicit interfaces
./bondmux-client -list-interfaces
./bondmux-client -uri "bondmux://..." -legs "Wi-Fi,Ethernet" -pipes 4

# Start directly from a saved client.json
./bondmux-client -config client.json
```

See [configs/client-socks5-hybrid.example.json](configs/client-socks5-hybrid.example.json) for a full JSON example combining a direct adapter with an external SOCKS5 link.

### OS notes

- **Linux:** to allow per-interface binding (`SO_BINDTODEVICE`) without running as root, grant `CAP_NET_RAW` once:
  ```bash
  sudo setcap cap_net_raw+ep ./bondmux-client
  ```
- **macOS:** if Gatekeeper blocks a downloaded binary, remove the quarantine attribute:
  ```bash
  xattr -d com.apple.quarantine ./bondmux-client
  ```

---

## Local ports

| Service | Default |
|---|---|
| Web Control Panel & JSON status (`/api/status`, `/stats`) | `127.0.0.1:10882` |
| HTTP / HTTPS proxy | `127.0.0.1:10881` |
| SOCKS5 proxy | `127.0.0.1:10880` |

## Building and testing

Requires Go 1.23+. Zero external Go dependencies.

```bash
go vet ./...
go test -race -v ./...
```

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).
