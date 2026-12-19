# BondMux

User-space TCP stream bonder written in Go (standard library only). Combines two or more network interfaces (Wi-Fi + USB tethering, Wi-Fi + Ethernet, dual ISP, etc.) into a single local HTTP/HTTPS and SOCKS5 proxy without TUN drivers or OS routing changes.

Turkish documentation: [docs/README.tr.md](docs/README.tr.md)

[![CI](https://github.com/covetedx/bondmux/actions/workflows/ci.yml/badge.svg)](https://github.com/covetedx/bondmux/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

![BondMux Web UI](docs/screenshot.png)

## How it works

```text
App / Browser (HTTP :10881, SOCKS5 :10880)
                  |
           bondmux-client (Web UI :10882)
         +--------+--------+
     Interface 1       Interface 2 ... N
     TLS 1.3 pipes     TLS 1.3 pipes (64 KB chunks)
         +--------+--------+
           bondmux-server (VPS TCP :10550)
                  |
               Internet
```

- Stripes 64 KB chunks across parallel TLS 1.3 pipes per interface and reorders them on the receiving side.
- Uses windowed `minRTT` BDP flow control and `TCP_NOTSENT_LOWAT` on Linux so a slower link does not stall faster links.
- Detects dead pipes via read timeout and re-dispatches un-ACKed chunks over surviving links.
- Binds sockets per interface on Windows (`IP_UNICAST_IF`), Linux (`SO_BINDTODEVICE`), and macOS (`IP_BOUND_IF`).
- Supports `N` interfaces with live hot-plug detection (`-auto`) or explicit interface selection (`-legs`), plus optional per-leg upstream `via_socks5`.
- Enforces TLS 1.3 with SPKI SHA-256 certificate pinning and blocks private/internal SSRF targets on the server.

## Server setup

Open TCP port `10550` on your Linux VPS firewall / security group.

### Docker Compose

```bash
git clone https://github.com/covetedx/bondmux.git
cd bondmux
docker compose up -d
docker compose exec bondmux bondmux-server -config /data/server.json -print-uri -public-host YOUR_SERVER_IP
```

Enabling TCP BBR on the Linux host is recommended when running in Docker:

```bash
sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr
```

### Linux systemd installer

```bash
git clone https://github.com/covetedx/bondmux.git
cd bondmux
./deploy/install.sh --public-host=YOUR_SERVER_IP
```

This builds or downloads `bondmux-server`, configures TCP BBR + socket buffers, sets up an unprivileged `bondmux` systemd service, and prints a `bondmux://` URI.

## Client usage

Download a binary from [Releases](https://github.com/covetedx/bondmux/releases) or build from source:

```bash
go build -o bondmux-client ./cmd/bondmux-client
```

### Web UI (default when run with no arguments)

Run `bondmux-client` without flags (or double-click `bondmux-client.exe`). It opens `http://127.0.0.1:10882/` where you can paste the `bondmux://` URI, toggle auto-detect or individual interfaces, add optional **External SOCKS5 links** (to combine physical adapters with Xray, Happ, SSH `-D`, or RDPSafe-VPN), switch Windows System Proxy, and watch live per-interface throughput and RTT.

### CLI

```bash
# Auto-detect active interfaces (with hot-plug)
./bondmux-client -uri "bondmux://TOKEN@YOUR_SERVER_IP:10550?pin=PIN" -auto

# Windows with automatic System Proxy (restored on exit)
bondmux-client.exe -uri "bondmux://TOKEN@YOUR_SERVER_IP:10550?pin=PIN" -auto -system-proxy

# Explicit interfaces
./bondmux-client -list-interfaces
./bondmux-client -uri "bondmux://..." -legs "Wi-Fi,Ethernet" -pipes 4

# Config file
./bondmux-client -config client.json
```

Linux: to allow `SO_BINDTODEVICE` without root, grant `CAP_NET_RAW` once:

```bash
sudo setcap cap_net_raw+ep ./bondmux-client
```

macOS: if Gatekeeper blocks a downloaded binary, remove the quarantine attribute:

```bash
xattr -d com.apple.quarantine ./bondmux-client
```

## Local ports

| Service | Default |
|---|---|
| Web UI & JSON status (`/api/status`, `/stats`) | `127.0.0.1:10882` |
| HTTP / HTTPS proxy | `127.0.0.1:10881` |
| SOCKS5 proxy | `127.0.0.1:10880` |

Example configs (including upstream SOCKS5 hybrid legs) are in [configs/](configs/).

## Building and testing

Requires Go 1.23+. No external Go dependencies.

```bash
go vet ./...
go test -race -v ./...
```

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).
