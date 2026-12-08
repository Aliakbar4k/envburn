# EnvBurn

[![CI & Security](https://github.com/Aliakbar4k/envburn/actions/workflows/ci.yml/badge.svg)](https://github.com/Aliakbar4k/envburn/actions/workflows/ci.yml)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)](./LICENSE)

**Zero-knowledge, burn-after-reading `.env` and secret sharing platform.**

Stop pasting database URLs, API keys, and `.env` files into Slack, Telegram, or email. **EnvBurn** encrypts secrets **100% in your browser** using **AES-256-GCM** and embeds the decryption key only in the URL `#fragment` — the server never sees your plaintext or your key.

---

## Key Features

- **True Zero-Knowledge E2E Encryption:** Uses the native browser **Web Crypto API (`AES-256-GCM`)** with a fresh 256-bit key and 96-bit IV per secret.
- **Optional Passphrase Lock:** Adds **PBKDF2-SHA256 (210,000 iterations)** + **HKDF-SHA256** key derivation on top of the URL key.
- **Burn After Reading & TTL:** Auto-destroys secrets after `1 / 3 / 5` views or `10m / 1h / 24h / 7d` expiration, plus instant manual burn.
- **Anti-Bot Preview Protection:** Separate metadata peek (`GET /meta`) and explicit reveal (`POST /reveal`) so Slack/Telegram link-preview bots never burn your secret.
- **`.env` Drag & Drop + One-Click Download:** Drop `.env` files straight into the editor and let recipients download them cleanly.
- **DevSecOps Hardened:** Strict CSP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, rate limiting, non-root multi-stage Docker container with `read_only: true` and `cap_drop: [ALL]`.

---

## How Zero-Knowledge Works

```mermaid
sequenceDiagram
    participant Sender as Sender Browser
    participant Server as EnvBurn API (Zero-Knowledge)
    participant Recipient as Recipient Browser

    Sender->>Sender: Generate 256-bit key + 96-bit IV
    Sender->>Sender: Encrypt secret with AES-256-GCM (+ optional PBKDF2)
    Sender->>Server: POST /api/secrets (ciphertext + IV + TTL)
    Server-->>Sender: Returns { id }
    Sender->>Recipient: Share link: /s/{id}#k={256-bit-key}
    Note over Recipient,Server: Browser NEVER sends #k=... fragment to server
    Recipient->>Server: GET /api/secrets/{id}/meta (safe peek)
    Recipient->>Server: POST /api/secrets/{id}/reveal (consumes view / burns)
    Server-->>Recipient: Returns ciphertext + IV (and deletes if viewsLeft=0)
    Recipient->>Recipient: Decrypt locally in browser memory
```

---

## Quick Start

### Local Development

```bash
git clone https://github.com/Aliakbar4k/envburn.git
cd envburn
npm install
npm run dev
```

- Frontend: `http://localhost:5173`
- API Server: `http://localhost:3001`

### Docker (1-Command Hardened Deployment)

```bash
docker compose up --build -d
```

App runs on `http://localhost:3001`.

---

## Scripts

```bash
npm run dev        # Start React + Express dev servers concurrently
npm run typecheck  # Type-check client and server TypeScript
npm test           # Run backend store unit tests
npm run build      # Build production client + server bundles
npm start          # Run production server
```

---

## Roadmap

- [ ] Optional Redis storage adapter for multi-instance deployments
- [ ] CLI companion (`npx envburn push .env`)
- [ ] Team workspaces & audit logs (SaaS tier)

---

## Security & License

- See [SECURITY.md](./SECURITY.md) for cryptographic details and vulnerability reporting.
- Licensed under [MIT](./LICENSE).
