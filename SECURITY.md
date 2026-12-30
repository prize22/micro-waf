# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `main` / latest release tag | yes |
| older tags | best-effort only |

## Reporting a Vulnerability

Please report security issues privately. Do **not** open a public GitHub issue for suspected vulnerabilities.

- Preferred: GitHub private vulnerability reporting (Security tab) for this repository.
- Fallback: contact the maintainer via GitHub (@prize22) with reproduction details.

Include: affected version/commit, config snippet, reproduction request(s), impact assessment, and any logs (redacted).

## Disclosure Process

- We will acknowledge receipt as soon as practical.
- We will validate impact and scope, then prepare a fix and regression tests.
- Coordinated disclosure is preferred; please allow reasonable time for a fix/release.

## Operational Security Notes

- **Trusted proxies**: configure `trusted_proxies` only with real edge/CDN/LB CIDRs. Misconfiguration can allow client IP spoofing.
- **Fail-safe defaults**: keep admin endpoints internal; start in `monitor` mode, tune, then enforce.
- **Body inspection**: compressed request bodies are rejected (415) by default for safe inspection; do not disable limits.
- **Secrets**: never commit keys/tokens/certs; keep TLS/ACME material outside the repo.
