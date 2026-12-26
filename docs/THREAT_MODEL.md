# Vaultify Threat Model

## Core Question: "What happens if the user forgets their Master Password?"

**Answer: Their data is permanently lost forever.**

Neither Vaultify's developers, database administrators, hosting provider, nor law enforcement can reset the Master Password or recover the encrypted vault.

### Why This Is a Feature — Not a Bug
Traditional "Forgot Password?" reset flows work because the service either:
1. Stores your data in plaintext (or encrypted with a server-owned key), allowing admins to read it, **or**
2. Keeps a hidden recovery key / backdoor that can decrypt your vault without your permission.

Both approaches fundamentally violate **Zero-Knowledge Security**. A backdoor that lets "support" recover your vault is also a target for attackers, rogue insiders, or compromised servers.

In Vaultify:
- The **Encryption Key** is derived exclusively in the browser from the user's Master Password + unique 256-bit salt using PBKDF2-HMAC-SHA256 (`310,000` iterations) and HKDF-SHA256.
- The **Master Password** is never sent to the server (in fact, the server explicitly rejects any payload containing `masterPassword` or `password`).
- The **Encryption Key** is marked `extractable: false` and never leaves browser memory.
- Therefore, **only the user's Master Password can mathematically unlock the AES-256-GCM ciphertext**. Losing it means permanent data loss — proving that nobody else can ever read your secrets either.

> **Mitigation for Users:** Use a memorable high-entropy passphrase (e.g., 4–6 random words) and store a physical emergency copy in a safe deposit box or trusted offline location.

---

## Threat Matrix

| Threat | Impact Without Mitigation | Vaultify Mitigation | Residual Risk |
|---|---|---|---|
| **Full Server / Database Breach** | Attackers read all user passwords. | Database holds only AES-256-GCM encrypted JSON blobs (`TEXT` column) and `scrypt`-hashed `authKey`s. TOTP secrets are encrypted at rest. | Offline brute force against very weak Master Passwords (mitigated by 310k PBKDF2 iterations + unique 256-bit salt). |
| **Malicious / Curious Admin** | Admins inspect user secrets. | Zero-knowledge design: admin sees only Base64 ciphertext (`iv`, `ciphertext`, `aad`). | Admin could serve malicious JS in future deployments (mitigate via reproducible builds / SRI / self-hosting). |
| **Stolen `authKey` (Credential Leak)** | Attacker logs in and downloads encrypted vault. | `authKey` cannot decrypt the vault (HKDF domain separation). With **TOTP 2FA** enabled, a stolen `authKey` only receives a restricted `pending_2fa` JWT that cannot access `/vault`. | Attacker with both `authKey` AND live TOTP code could download ciphertext (still cannot read it without Master Password). |
| **Network Interception (MITM)** | Eavesdropper captures `authKey` or JWT. | Strict HTTPS/TLS enforcement (`ENFORCE_HTTPS=true`), HSTS preload header, CSP restrictions. | Compromised client root CA outside app control. |
| **Vault Blob Tampering** | Attacker alters ciphertext to corrupt/modify entries. | AES-256-GCM provides a 128-bit authentication tag + optional AAD binding (`vaultify:vault:v1`); any single flipped bit aborts decryption. | Denial of service (deleting ciphertext; mitigated by backups & optimistic version checks). |
| **Brute Force / Account Enumeration** | Attacker guesses accounts or passwords online. | Rate limiting on `/auth`, constant-time `timingSafeEqual` verification, and deterministic HMAC decoy salts on `GET /auth/salt` for unknown emails. | Distributed slow botnet attacks (mitigate via WAF / CAPTCHA in production). |
| **Walk-Away / Shared Device** | Someone reads unlocked browser tab. | Configurable inactivity **Auto-Lock** clears decrypted entries from Redux state and drops the `CryptoKey` from memory. Clipboard auto-clears after 30 seconds. | Local OS malware/keylogger running while unlocked. |
| **Third-Party Breach API Privacy Leak** | Checking accounts leaks stored emails/passwords to external APIs. | **k-Anonymity**: SHA-1 computed locally; only the first 5 uppercase hex chars are transmitted. Matching happens solely in browser memory. | Theoretical traffic correlation (mitigated by `Add-Padding: true` on HIBP & decoy padding on `/breach/range/:prefix`). |
| **XSS (Cross-Site Scripting)** | Malicious script steals secrets from DOM/storage. | Strict CSP via `helmet`, React JSX escaping, no `localStorage`/`sessionStorage` token storage, non-extractable `CryptoKey`. | Any zero-day XSS while the vault is actively unlocked could read visible DOM entries. |

---

## Out of Scope / Future Production Hardening
- Switching KDF to **Argon2id** (via WASM) for stronger memory-hard GPU/ASIC resistance alongside PBKDF2.
- Refresh-token rotation and device/session revocation list in Redis/PostgreSQL.
- Encrypted automated vault export/backup & Master Password rotation (re-encrypting blob with new salt + KDF).
- Subresource Integrity (SRI) and hardware security key (WebAuthn / FIDO2) second factor.
