# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.1.x   | Yes       |
| 1.0.x   | Security fixes only |

## Security Architecture
- **Zero runtime dependencies:** Uses Node.js built-in modules only, eliminating third-party supply-chain risk.
- **Strict SSRF protection:** Blocks loopback, link-local, metadata (`169.254.169.254`), and private IPv4/IPv6 ranges across all HTTP inspection tools (verified by automated SSRF test vectors in `test/test.js`).
- **Local-only execution:** Runs over standard MCP stdio inside a non-root container (`USER node`).

## Reporting a Vulnerability
Please report security issues privately to `matiascorrea2024@gmail.com`. We acknowledge reports within 48 hours and issue patches promptly.
