# Security Policy

## Cryptographic Design

- **Client-side AES-256-GCM** via native browser Web Crypto API (`crypto.subtle`).
- **Zero-Knowledge Key Transport**: The 256-bit decryption key is stored exclusively in the URL fragment (`#k=...`), which browsers do not transmit in HTTP requests or server logs.
- **Optional Passphrase Hardening**: When a passphrase is set, the client derives 256 bits via **PBKDF2-SHA256 (210,000 iterations, random 16-byte salt)** and combines it with the URL fragment key using **HKDF-SHA256**.
- **Anti-Bot Burn Protection**: Viewing `/s/:id` only fetches safe metadata (`GET /api/secrets/:id/meta`); revealing requires an explicit `POST /api/secrets/:id/reveal` click so Slack/Telegram/Discord link-preview bots cannot accidentally burn secrets.
- **Hardened HTTP & Container Defaults**: Strict CSP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, rate limiting, non-root Docker user, `read_only` filesystem, and `cap_drop: [ALL]`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Report privately via [GitHub Security Advisories](https://github.com/Aliakbar4k/envburn/security/advisories/new).
