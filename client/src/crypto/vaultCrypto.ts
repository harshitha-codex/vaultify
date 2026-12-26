/**
 * Vaultify Cryptographic Library (Client-Side Zero-Knowledge Core)
 * ================================================================
 * Uses exclusively the native Web Crypto API (`globalThis.crypto.subtle`),
 * which runs in all modern browsers (over HTTPS/localhost) and Node.js 20+.
 *
 * Key Derivation Architecture
 * ---------------------------
 *   Master Password + Unique Random Salt (32 bytes)
 *            │
 *            ▼  PBKDF2-HMAC-SHA256 (default: 310,000 iterations)
 *      256-bit Master Bits (ephemeral; wiped from memory immediately after HKDF)
 *            │
 *            ▼  HKDF-SHA256 (domain-separated `info` labels)
 *      ┌─────┴──────────────────────────────────┐
 *      ▼                                        ▼
 *   Encryption Key (AES-256-GCM)           Auth Key (256-bit Base64)
 *   • Non-extractable CryptoKey            • Sent to server for authentication
 *   • NEVER leaves the browser             • Server re-hashes it with scrypt + salt
 *   • Used exclusively for vault I/O       • Cannot be used to derive Encryption Key
 *
 * Authenticated Encryption Format
 * -------------------------------
 *   AES-256-GCM with a fresh, CSPRNG-generated 96-bit (12-byte) IV on every write.
 *   Optional Additional Authenticated Data (AAD) binds metadata to the auth tag.
 *   Ciphertext is stored inside a versioned JSON envelope containing NO plaintext.
 */

export const CRYPTO_DEFAULTS = {
  /** Minimum recommended iterations (spec requires 100,000+; OWASP baseline is 310,000–600,000). */
  PBKDF2_ITERATIONS: 310_000,
  MIN_PBKDF2_ITERATIONS: 100_000,
  SALT_LENGTH_BYTES: 32,
  IV_LENGTH_BYTES: 12,
  KEY_LENGTH_BITS: 256,
  ENVELOPE_VERSION: 1,
  ALGORITHM: "AES-256-GCM",
  HKDF_INFO_ENCRYPTION: "vaultify-encryption-key-v1",
  HKDF_INFO_AUTH: "vaultify-auth-key-v1",
} as const;

export interface DerivedKeys {
  /** Non-extractable AES-256-GCM CryptoKey that never leaves the client. */
  encryptionKey: CryptoKey;
  /** Base64-encoded 256-bit authentication key sent to the backend. */
  authKey: string;
  /** Base64-encoded per-user salt used during PBKDF2 derivation. */
  salt: string;
  /** Iteration count recorded so future upgrades remain backwards-compatible. */
  iterations: number;
}

export interface EncryptedEnvelope {
  version: typeof CRYPTO_DEFAULTS.ENVELOPE_VERSION;
  alg: typeof CRYPTO_DEFAULTS.ALGORITHM;
  /** Base64-encoded 96-bit (12-byte) initialization vector. */
  iv: string;
  /** Base64-encoded AES-GCM ciphertext including the 128-bit authentication tag. */
  ciphertext: string;
  /** Optional Base64-encoded Additional Authenticated Data (AAD). */
  aad?: string;
}

export interface EncryptOptions {
  /** Optional context string bound to the GCM authentication tag (e.g. "vault:v1"). */
  aad?: string;
  /** Optional explicit IV (for deterministic unit testing ONLY; never reuse in production). */
  iv?: Uint8Array<ArrayBuffer>;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function getSubtle(): SubtleCrypto {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || !cryptoObj.subtle) {
    throw new Error(
      "Web Crypto API is unavailable. Vaultify requires a secure context (HTTPS or localhost)."
    );
  }
  return cryptoObj.subtle;
}

/** Generate a cryptographically secure random salt (default 32 bytes / 256 bits), returned as Base64. */
export function generateSalt(byteLength: number = CRYPTO_DEFAULTS.SALT_LENGTH_BYTES): string {
  const bytes = new Uint8Array(new ArrayBuffer(byteLength));
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64(bytes);
}

/** Generate a cryptographically secure random 96-bit (12-byte) IV for AES-256-GCM. */
export function generateIv(): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(new ArrayBuffer(CRYPTO_DEFAULTS.IV_LENGTH_BYTES));
  globalThis.crypto.getRandomValues(iv);
  return iv;
}

/** Convert a Uint8Array to a standard Base64 string without stack overflow on large blobs. */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

/** Convert a standard Base64 string back to a Uint8Array backed by a concrete ArrayBuffer. */
export function base64ToBytes(base64: string): Uint8Array<ArrayBuffer> {
  if (typeof base64 !== "string" || base64.length === 0) {
    throw new Error("Invalid base64 input.");
  }
  const binary = atob(base64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Encode a UTF-8 string into a Uint8Array backed by a fresh ArrayBuffer. */
function encodeUtf8(value: string): Uint8Array<ArrayBuffer> {
  const encoded = textEncoder.encode(value);
  const buffer = new ArrayBuffer(encoded.byteLength);
  const copy = new Uint8Array(buffer);
  copy.set(encoded);
  return copy;
}

/** Best-effort wipe of sensitive byte arrays once they are no longer needed. */
export function zeroize(bytes: Uint8Array): void {
  bytes.fill(0);
}

/** Validate KDF parameters so weak configurations cannot slip through silently. */
function validateKdfParams(masterPassword: string, saltBase64: string, iterations: number): Uint8Array<ArrayBuffer> {
  if (typeof masterPassword !== "string" || masterPassword.length === 0) {
    throw new Error("Master password must not be empty.");
  }
  if (!Number.isInteger(iterations) || iterations < CRYPTO_DEFAULTS.MIN_PBKDF2_ITERATIONS) {
    throw new Error(
      `PBKDF2 iteration count must be an integer >= ${CRYPTO_DEFAULTS.MIN_PBKDF2_ITERATIONS}.`
    );
  }
  const saltBytes = base64ToBytes(saltBase64);
  if (saltBytes.byteLength < 16) {
    throw new Error("Salt must be at least 16 bytes (128 bits).");
  }
  return saltBytes;
}

/**
 * Derive both the client-side AES-256-GCM Encryption Key and the server-facing Auth Key
 * from the user's Master Password using PBKDF2-HMAC-SHA256 followed by HKDF-SHA256.
 *
 * The two resulting keys are cryptographically independent via HKDF domain separation.
 * Compromising `authKey` gives zero ability to recover `encryptionKey` or the Master Password.
 */
export async function deriveKeys(
  masterPassword: string,
  saltBase64: string,
  iterations: number = CRYPTO_DEFAULTS.PBKDF2_ITERATIONS
): Promise<DerivedKeys> {
  const subtle = getSubtle();
  const saltBytes = validateKdfParams(masterPassword, saltBase64, iterations);
  const passwordBytes = encodeUtf8(masterPassword);

  let masterBits: ArrayBuffer | null = null;

  try {
    // Step 1: Import raw Master Password as a PBKDF2 base key (non-extractable)
    const pbkdf2Key = await subtle.importKey(
      "raw",
      passwordBytes,
      { name: "PBKDF2" },
      false,
      ["deriveBits"]
    );

    // Step 2: Stretch password with PBKDF2-HMAC-SHA256 + unique salt + high iteration count
    masterBits = await subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations,
        hash: "SHA-256",
      },
      pbkdf2Key,
      CRYPTO_DEFAULTS.KEY_LENGTH_BITS
    );

    // Step 3: Import stretched key material into HKDF-SHA256 for domain separation
    const hkdfKey = await subtle.importKey(
      "raw",
      masterBits,
      { name: "HKDF" },
      false,
      ["deriveKey", "deriveBits"]
    );

    // Step 4a: Derive the local-only, non-extractable AES-256-GCM Encryption Key
    const encryptionKey = await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltBytes,
        info: encodeUtf8(CRYPTO_DEFAULTS.HKDF_INFO_ENCRYPTION),
      },
      hkdfKey,
      { name: "AES-GCM", length: CRYPTO_DEFAULTS.KEY_LENGTH_BITS },
      false, // non-extractable: JS cannot read raw key bytes
      ["encrypt", "decrypt"]
    );

    // Step 4b: Derive the separate 256-bit Auth Key sent to the server for authentication
    const authKeyBits = await subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltBytes,
        info: encodeUtf8(CRYPTO_DEFAULTS.HKDF_INFO_AUTH),
      },
      hkdfKey,
      CRYPTO_DEFAULTS.KEY_LENGTH_BITS
    );

    const authKeyBytes = new Uint8Array(authKeyBits);
    const authKey = bytesToBase64(authKeyBytes);
    zeroize(authKeyBytes);

    return {
      encryptionKey,
      authKey,
      salt: saltBase64,
      iterations,
    };
  } finally {
    // Best-effort wipe of ephemeral password and master key material
    zeroize(passwordBytes);
    if (masterBits) {
      zeroize(new Uint8Array(masterBits));
    }
  }
}

/**
 * Convenience wrapper matching the project spec deliverable signature:
 * derives the non-extractable AES-256-GCM encryption key for a Master Password and salt.
 */
export async function deriveKey(
  masterPassword: string,
  saltBase64: string,
  iterations: number = CRYPTO_DEFAULTS.PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  const { encryptionKey } = await deriveKeys(masterPassword, saltBase64, iterations);
  return encryptionKey;
}

/**
 * Encrypt a plaintext UTF-8 string using AES-256-GCM with a random 96-bit IV.
 * Returns a self-describing, JSON-serializable EncryptedEnvelope.
 */
export async function encrypt(
  plaintext: string,
  encryptionKey: CryptoKey,
  options: EncryptOptions = {}
): Promise<EncryptedEnvelope> {
  if (typeof plaintext !== "string") {
    throw new Error("Plaintext must be a string.");
  }
  const subtle = getSubtle();
  const iv = options.iv ?? generateIv();
  if (iv.byteLength !== CRYPTO_DEFAULTS.IV_LENGTH_BYTES) {
    throw new Error(`AES-GCM IV must be ${CRYPTO_DEFAULTS.IV_LENGTH_BYTES} bytes.`);
  }

  const plaintextBytes = encodeUtf8(plaintext);
  const aadBytes = options.aad ? encodeUtf8(options.aad) : undefined;

  try {
    const algorithm: AesGcmParams = aadBytes
      ? { name: "AES-GCM", iv, additionalData: aadBytes, tagLength: 128 }
      : { name: "AES-GCM", iv, tagLength: 128 };

    const cipherBuffer = await subtle.encrypt(algorithm, encryptionKey, plaintextBytes);
    const envelope: EncryptedEnvelope = {
      version: CRYPTO_DEFAULTS.ENVELOPE_VERSION,
      alg: CRYPTO_DEFAULTS.ALGORITHM,
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(cipherBuffer)),
    };
    if (options.aad !== undefined) {
      envelope.aad = bytesToBase64(aadBytes!);
    }
    return envelope;
  } finally {
    zeroize(plaintextBytes);
  }
}

/**
 * Encrypt any JSON-serializable object into a serialized encrypted JSON string ready
 * to be sent to the "dumb" backend (`PUT /vault`).
 */
export async function encryptVaultBlob<T>(
  data: T,
  encryptionKey: CryptoKey,
  options: EncryptOptions = {}
): Promise<string> {
  const envelope = await encrypt(JSON.stringify(data), encryptionKey, options);
  return JSON.stringify(envelope);
}

/**
 * Validate the shape of an EncryptedEnvelope before handing it to Web Crypto.
 */
export function isValidEnvelope(value: unknown): value is EncryptedEnvelope {
  if (!value || typeof value !== "object") return false;
  const env = value as Partial<EncryptedEnvelope>;
  return (
    env.version === CRYPTO_DEFAULTS.ENVELOPE_VERSION &&
    env.alg === CRYPTO_DEFAULTS.ALGORITHM &&
    typeof env.iv === "string" &&
    env.iv.length > 0 &&
    typeof env.ciphertext === "string" &&
    env.ciphertext.length > 0 &&
    (env.aad === undefined || typeof env.aad === "string")
  );
}

/**
 * Decrypt an EncryptedEnvelope using AES-256-GCM.
 * Automatically verifies the 128-bit authentication tag; throws on wrong key or tampering.
 */
export async function decrypt(
  envelope: EncryptedEnvelope,
  encryptionKey: CryptoKey
): Promise<string> {
  if (!isValidEnvelope(envelope)) {
    throw new Error("Invalid encrypted vault envelope format.");
  }

  const subtle = getSubtle();
  const iv = base64ToBytes(envelope.iv);
  if (iv.byteLength !== CRYPTO_DEFAULTS.IV_LENGTH_BYTES) {
    throw new Error("Invalid IV length in encrypted envelope.");
  }
  const ciphertext = base64ToBytes(envelope.ciphertext);
  const aadBytes = envelope.aad ? base64ToBytes(envelope.aad) : undefined;

  const algorithm: AesGcmParams = aadBytes
    ? { name: "AES-GCM", iv, additionalData: aadBytes, tagLength: 128 }
    : { name: "AES-GCM", iv, tagLength: 128 };

  let plainBuffer: ArrayBuffer;
  try {
    plainBuffer = await subtle.decrypt(algorithm, encryptionKey, ciphertext);
  } catch {
    throw new Error("Decryption failed: invalid master password or corrupted/tampered vault data.");
  }

  const plainBytes = new Uint8Array(plainBuffer);
  try {
    return textDecoder.decode(plainBytes);
  } finally {
    zeroize(plainBytes);
  }
}

/**
 * Parse and decrypt a serialized encrypted vault blob JSON string into type `T`.
 */
export async function decryptVaultBlob<T>(
  serializedEnvelope: string,
  encryptionKey: CryptoKey
): Promise<T> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(serializedEnvelope);
  } catch {
    throw new Error("Encrypted vault payload is not valid JSON.");
  }
  const plaintext = await decrypt(parsed as EncryptedEnvelope, encryptionKey);
  return JSON.parse(plaintext) as T;
}

/**
 * Compute a hex-encoded SHA-1 digest using the Web Crypto API.
 * Used exclusively client-side for k-Anonymity breach checks (only the first 5 hex chars leave the client).
 */
export async function sha1Hex(input: string): Promise<string> {
  const bytes = encodeUtf8(input);
  const hashBuffer = await getSubtle().digest("SHA-1", bytes);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

/**
 * Compute a hex-encoded SHA-256 digest using the Web Crypto API.
 */
export async function sha256Hex(input: string): Promise<string> {
  const bytes = encodeUtf8(input);
  const hashBuffer = await getSubtle().digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
