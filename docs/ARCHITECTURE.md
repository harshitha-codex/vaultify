# Vaultify Architecture Diagram & Cryptographic Design

Vaultify follows a strict **Zero-Knowledge ("Trust No One") Architecture**. All key derivation, encryption, decryption, and SHA-1 breach hashing run exclusively inside the user's browser via the native **Web Crypto API**.

## 1. Key Derivation & Split Architecture

```mermaid
flowchart TD
    MP["Master Password (User Input)"]
    SALT["Unique 256-bit Random Salt"]
    PBKDF2["PBKDF2-HMAC-SHA256 (310,000+ iterations)"]
    MB["256-bit Ephemeral Master Bits (wiped after HKDF)"]
    HKDF["HKDF-SHA256 (Domain Separation)"]

    EK["Encryption Key (AES-256-GCM, non-extractable)"]
    AK["Auth Key (256-bit Base64)"]

    BROWSER["Browser Memory Only (NEVER leaves client)"]
    VAULT_PLAIN["Decrypted Vault JSON (Redux State)"]
    ENV["Encrypted JSON Envelope (iv + ciphertext + tag + aad)"]

    SERVER["Node.js / Express Dumb Server (HTTPS/TLS)"]
    SCRYPT["scrypt(authKey, random salt)"]
    DB[("Database: PostgreSQL / SQLite (TEXT column)")]

    MP --> PBKDF2
    SALT --> PBKDF2
    PBKDF2 --> MB
    MB --> HKDF

    HKDF -- "info: vaultify-encryption-key-v1" --> EK
    HKDF -- "info: vaultify-auth-key-v1" --> AK

    EK --> BROWSER
    BROWSER --> VAULT_PLAIN
    VAULT_PLAIN -- "AES-256-GCM (fresh 96-bit IV)" --> ENV
    ENV -- "PUT /vault (JWT required)" --> SERVER
    SERVER --> DB

    AK -- "POST /auth/login (HTTPS)" --> SERVER
    SERVER --> SCRYPT
    SCRYPT --> DB
```

### Why Two Separate Keys?
- **Cryptographic independence:** Knowing `authKey` (even if intercepted during a server compromise) gives **zero** ability to derive `encryptionKey` or recover the Master Password, because HKDF-SHA256 uses distinct domain-separation `info` labels.
- **Defense in depth:** The server *never* stores raw `authKey` either — it re-hashes `authKey` with Node's `crypto.scrypt` and a unique random salt before persisting.
- **Non-extractable browser key:** `encryptionKey` is imported with `extractable: false`, meaning even JavaScript executing inside the page cannot export raw key bytes via `crypto.subtle.exportKey`.

## 2. Authentication, 2FA, and Vault Sync Flow

```mermaid
sequenceDiagram
    participant U as User
    participant C as React Client (Web Crypto)
    participant S as Express API (Dumb Server)
    participant D as Database (TEXT/BLOB)

    U->>C: Enter Email + Master Password
    C->>S: GET /auth/salt?email=...
    S-->>C: { salt, iterations } (HMAC decoy if unknown)
    C->>C: PBKDF2 -> HKDF -> (encryptionKey, authKey)
    C->>S: POST /auth/login { email, authKey }
    S->>D: Verify scrypt(authKey) (timingSafeEqual)
    alt 2FA Enabled
        S-->>C: { requires2FA: true, tempToken (pending_2fa) }
        Note over C,S: tempToken CANNOT access /vault (401)
        U->>C: Enter 6-digit TOTP or Recovery Code
        C->>S: POST /auth/2fa/login (Bearer tempToken)
        S-->>C: { token (session JWT) }
    else 2FA Disabled
        S-->>C: { token (session JWT) }
    end
    C->>S: GET /vault (Bearer session JWT)
    S->>D: SELECT encrypted_blob, version
    S-->>C: { encryptedVault (unreadable JSON), version }
    C->>C: AES-256-GCM Decrypt (encryptionKey) -> Redux
    U->>C: Add / Edit / Delete Password
    C->>C: AES-256-GCM Encrypt (fresh 96-bit IV)
    C->>S: PUT /vault { encryptedVault, expectedVersion }
    S->>D: UPDATE vaults (optimistic lock)
```

## 3. Privacy-Preserving k-Anonymity Breach Check

```mermaid
flowchart LR
    IDENT["Stored Username or Password"] --> SHA1["Local SHA-1 Hash (Web Crypto)"]
    SHA1 --> SPLIT["Split Digest"]
    SPLIT -- "First 5 hex chars ONLY" --> API["Range API (/breach/range/:prefix or HIBP)"]
    SPLIT -- "Remaining 35 hex chars (stays local)" --> CMP["Local Suffix Comparison"]
    API -- "Bucket of matching suffixes + decoys" --> CMP
    CMP --> RES["Breach Status Report"]
```

## 4. Storage & Transport Security
- **Database Column Type:** `vaults.encrypted_blob` uses `TEXT` (PostgreSQL & SQLite) to accommodate large vaults (up to `MAX_VAULT_BYTES`, default 5 MB).
- **Transport:** `enforceHttps` middleware strictly blocks plaintext HTTP in production (or when `ENFORCE_HTTPS=true`), paired with `helmet` HSTS headers (`max-age=31536000; includeSubDomains; preload`).
- **Session Hygiene:** JWTs and `CryptoKey` objects exist strictly in JS heap memory (never `localStorage` / `sessionStorage`). Inactivity auto-lock clears decrypted Redux state and drops the key reference.
- **2FA Secrets at Rest:** TOTP secrets are encrypted server-side with AES-256-GCM using `TOTP_ENCRYPTION_KEY`. Recovery codes are stored only as scrypt hashes.
