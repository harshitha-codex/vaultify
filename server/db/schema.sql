-- Vaultify PostgreSQL Schema
-- Zero-Knowledge Architecture:
--   • NO master password is ever transmitted or stored.
--   • `auth_key_hash` stores scrypt(client_derived_auth_key, random_salt).
--   • `encrypted_blob` stores ONLY AES-256-GCM ciphertext JSON (TEXT column for large vaults).
--   • `totp_secret_enc` stores the user's 2FA secret encrypted at rest (AES-256-GCM).

CREATE TABLE IF NOT EXISTS users (
  id                TEXT PRIMARY KEY,
  email             TEXT NOT NULL UNIQUE,
  kdf_salt          TEXT NOT NULL,
  kdf_iterations    INTEGER NOT NULL CHECK (kdf_iterations >= 100000),
  auth_key_hash     TEXT NOT NULL,
  totp_enabled      BOOLEAN NOT NULL DEFAULT FALSE,
  totp_secret_enc   TEXT,
  totp_pending_enc  TEXT,
  recovery_hashes   TEXT, -- JSON array of scrypt-hashed one-time recovery codes
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vaults (
  user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  encrypted_blob  TEXT, -- Holds versioned AES-256-GCM JSON envelope (never plaintext)
  version         INTEGER NOT NULL DEFAULT 0,
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
