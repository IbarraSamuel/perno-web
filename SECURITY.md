# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, report security issues privately using [GitHub Security Advisories](https://github.com/IbarraSamuel/perno-web/security/advisories/new).

Please include:
- A clear description of the vulnerability and affected component (e.g., router, JSON/multipart parser, `ServeDir`, `CompressionLayer`/`DecompressionLayer`, WebSockets, `perno_web.auth`, `perno_web.session`, `perno_web.security`, or `perno_web_mojn`).
- Minimal reproduction steps or a proof-of-concept test case (a `SimProactor` or `TestClient` reproducer is ideal).
- Version / commit SHA, platform, and Mojo toolchain version (`mojo --version`).

We aim to acknowledge reports within **72 hours** and coordinate remediation and disclosure once a fix is verified.

## Security Architecture & Hardening Guide

For details on `perno-web`'s built-in resource caps, decompression-bomb protection, TOCTOU-free `ServeDir` traversal defenses, WebSocket bounds, pure-Mojo constant-time cryptography (`SHA-256`/`SHA-512`/`HMAC-SHA256`/`HKDF-SHA256`/`XChaCha20-Poly1305`/`Ed25519`, zero `libcrypto` FFI), default-deny `TrustedProxyLayer`, `RateLimitLayer`, BREACH-hardened `CsrfLayer`, and `perno_web_mojn` strict parsing, see **[docs/security.md](docs/security.md)**.
