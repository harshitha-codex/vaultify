# Vaultify — Zero-Knowledge Web-Based Password Manager

**Live Application:** [https://vaultify-abyd.onrender.com](https://vaultify-abyd.onrender.com)  
**GitHub Repository:** [https://github.com/harshitha-codex/vaultify](https://github.com/harshitha-codex/vaultify)

Vaultify is a zero-knowledge password manager built strictly following the project specification across all four engineering phases. All key derivation, encryption, decryption, and SHA-1 breach hashing run **exclusively in the browser** via the native Web Crypto API. The backend acts strictly as a "dumb" storage locker for opaque AES-256-GCM encrypted JSON blobs.

---

## Phase-by-Phase Implementation Summary

### Phase 1: The Cryptographic Foundation (Client-Side)
- Dedicated, well-documented crypto library: [`client/src/crypto/vaultCrypto.ts`](client/src/crypto/vaultCrypto.ts)
- Implements `deriveKey`, `deriveKeys`, `encrypt`, `decrypt`, `encryptVaultBlob`, `decryptVaultBlob`, `generateSalt`, and `sha1Hex`.
- **KDF Split:** `Master Password + 256-bit Salt` → **PBKDF2-HMAC-SHA256** (`310,000` iterations, enforcing minimum `100,000`) → **HKDF-SHA256** domain separation:
  1. `encryptionKey`: Non-extractable `AES-256-GCM` `CryptoKey` (never leaves browser memory).
  2. `authKey`: Separate 256-bit key sent to the server for authentication.
- **Encryption:** AES-256-GCM with fresh CSPRNG 96-bit IV per write, 128-bit auth tag, and optional AAD (`vaultify:vault:v1`).
- Automated unit tests (`client/src/crypto/__tests__/vaultCrypto.test.ts`) + standalone demo (`client/src/crypto/phase1Demo.ts`).

### Phase 2: The Backend Storage (The Dumb Server)
- Node.js + Express + TypeScript backend in [`server/`](server/).
- **Authentication:** `GET /auth/salt` (with HMAC decoy salts against user enumeration), `POST /auth/register`, `POST /auth/login`, `GET /auth/me`.
  - Server **rejects** any request containing `masterPassword` or `password`.
  - Client-derived `authKey` is re-hashed using `crypto.scrypt` + per-user random salt and verified with `crypto.timingSafeEqual`.
  - Issues HS256 JWTs (`session` vs restricted `pending_2fa`).
- **Storage:** `GET /vault` and `PUT /vault` accept and return only validated AES-256-GCM JSON envelopes stored in a `TEXT` column with optimistic concurrency versioning (`409 Conflict` on stale write).
- **Database:** Persistent local SQLite (`sql.js`, zero native dependencies) out of the box, with drop-in **PostgreSQL** support via `DATABASE_URL` and [`server/db/schema.sql`](server/db/schema.sql).
- **Security:** HTTPS/TLS enforcement middleware (`ENFORCE_HTTPS=true` / `NODE_ENV=production`), `helmet` (HSTS + strict CSP), CORS allowlist, auth rate limiting, and payload size limits.

### Phase 3: The Vault Interface (Frontend)
- React 18 + TypeScript + Vite + **Redux Toolkit** in [`client/`](client/).
- **Decryption Flow:** Email + Master Password → fetch salt → derive keys locally → authenticate with `authKey` → fetch encrypted blob → decrypt locally → populate Redux state.
- **Manager UI:** Search, category filters, stats strip (weak/reused passwords, 2FA status), Add/Edit/Delete modal, show/hide toggles, copy username/password with **30-second clipboard auto-clear**.
- **CSPRNG Password Generator:** [`client/src/crypto/passwordGenerator.ts`](client/src/crypto/passwordGenerator.ts) using `crypto.getRandomValues` with rejection sampling (no modulo bias), configurable character classes, exclude ambiguous chars, and live entropy meter.
- **Auto-Lock & Logout:** Configurable inactivity timer (`useAutoLock`) clears decrypted vault entries from Redux state and drops the in-memory `CryptoKey`. Logout wipes JWT, key, and all vault state.
- **Sanity Check Deliverable:** **"View Raw Data"** button displays the exact AES-256-GCM encrypted JSON envelope stored on the server.

### Phase 4: Advanced Security Features & Hardening
- **Two-Factor Authentication (TOTP):** Built with `otplib` + `qrcode`. Includes QR setup, live 6-digit verification, single-use scrypt-hashed recovery codes, AES-256-GCM encryption of TOTP secrets at rest, and strict blocking of `pending_2fa` tokens on `/vault`.
- **k-Anonymity Breach Report:**
  - **Usernames/Emails:** Hashed locally with SHA-1; only the first 5 uppercase hex chars are sent to `GET /breach/range/:prefix` (padded with decoy suffixes; demo directory clearly labeled because HIBP's email breach API requires a paid API key).
  - **Passwords:** Live k-Anonymity check against HIBP Pwned Passwords Range API (`https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`).
- **Deliverables Docs:**
  - [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (Mermaid architecture diagrams)
  - [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) ("What happens if the user forgets their Master Password?" + threat matrix)
- **Security Audit:** Verified zero logging of sensitive credentials, keys, tokens, or decrypted vault entries anywhere in the codebase.

---

## Quick Start

### Prerequisites
- Node.js `>= 20.0.0`
- npm `>= 10.0.0`

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Environment (optional for local dev)
```bash
cp server/.env.example server/.env
```
(In development, Vaultify automatically uses ephemeral dev secrets and a persistent local SQLite database at `server/data/vaultify.db`. In production, `NODE_ENV=production` requires strong `JWT_SECRET`, `SERVER_PEPPER`, and `TOTP_ENCRYPTION_KEY`, and strictly enforces HTTPS.)

### 3. Run Both Server & Client
```bash
npm run dev
```
- Frontend UI: `http://localhost:5173`
- Backend API: `http://localhost:4000`

### 4. Run Tests & Typechecks
```bash
npm test          # Runs all client crypto/generator/breach tests + server API/2FA/HTTPS tests
npm run typecheck # Runs TypeScript type checks on both workspaces
npm run build     # Builds production client bundle + compiled server JS
```

---

## Deployment Checklist (HTTPS / TLS Required)
Web Crypto API requires a **secure context** (`https://` or `localhost`).

### Option A: Docker Compose (PostgreSQL + API + Nginx)
1. Create a `.env` file at the project root with strong random secrets (32+ chars each):
   - `POSTGRES_PASSWORD`
   - `JWT_SECRET`
   - `SERVER_PEPPER`
   - `TOTP_ENCRYPTION_KEY`
   - `CORS_ORIGIN=https://your-domain` (or `http://localhost:8080` for local container testing)
   - `ENFORCE_HTTPS=true` (when behind a TLS-terminating reverse proxy)
2. Launch the stack:
   ```bash
   docker compose up --build -d
   ```
   - Frontend + reverse proxy: `http://localhost:8080` (API routes `/auth`, `/vault`, `/breach`, `/health` proxied to `server:4000`).
   - Database schema auto-applies from `server/db/schema.sql`.

### Option B: Separate Managed Hosting
1. **Database:** Provision PostgreSQL and set `DATABASE_URL` (schema auto-applies from `server/db/schema.sql`).
2. **Backend:** Deploy `server/` with `NODE_ENV=production`, `ENFORCE_HTTPS=true`, `CORS_ORIGIN=https://your-frontend-domain`, and 32+ char random secrets for `JWT_SECRET`, `SERVER_PEPPER`, and `TOTP_ENCRYPTION_KEY`.
3. **Frontend:** Build `client/dist` (`npm --workspace client run build`) and deploy to Vercel/Netlify/Cloudflare Pages behind HTTPS, routing `/auth`, `/vault`, and `/breach` to your API origin (or updating the API base URL).

---

## Security Notes
- Demo breached usernames pre-seeded in `GET /breach/range/:prefix` (hashed as SHA-1 only): `alice@example.com`, `test@example.com`, `admin@example.com`, `john.doe@example.com`, `user@example.com`, `demo@vaultify.local`.
- Do **not** commit `.env` or `server/data/*.db`.
