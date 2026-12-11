# Security Policy

## Reporting a Vulnerability

Do not open a public issue for security bugs.
Report vulnerabilities privately via GitHub Security Advisories:
https://github.com/covetedx/bondmux/security/advisories/new

## Security notes

- Transport uses TLS 1.3 with mandatory SPKI SHA-256 public-key pinning.
- Server blocks private, loopback, link-local, multicast, and NAT64/6to4 target ranges by default.
- Local Web UI binds to `127.0.0.1` and enforces localhost `Host` and `Origin` checks.
- Do not commit `server.json`, `client.json`, or `bondmux://` URIs.
