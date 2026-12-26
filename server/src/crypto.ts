import crypto from "node:crypto";
import { config } from "./config.js";

const SCRYPT_KEYLEN = 64;
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;

/**
 * Hash a client-derived `authKey` (or recovery code) using scrypt with a unique random salt.
 * Defense-in-depth: even if the server database is dumped, attackers do not obtain raw authKeys.
 */
export async function hashSecret(secret: string): Promise<string> {
  const salt = crypto.randomBytes(16);
  const derived = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(
      secret,
      salt,
      SCRYPT_KEYLEN,
      { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P },
      (err, key) => {
        if (err) reject(err);
        else resolve(key);
      }
    );
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString("base64")}$${derived.toString("base64")}`;
}

/** Verify a client-derived `authKey` against a stored scrypt hash in constant time. */
export async function verifySecret(secret: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") {
    return false;
  }
  const n = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  const salt = Buffer.from(parts[4], "base64");
  const expected = Buffer.from(parts[5], "base64");

  const derived = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(secret, salt, expected.length, { N: n, r, p }, (err, key) => {
      if (err) reject(err);
      else resolve(key);
    });
  });

  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

/**
 * Generate a deterministic fake KDF salt for non-existent emails so attackers
 * cannot distinguish registered from unregistered accounts via `GET /auth/salt`.
 */
export function deriveDecoySalt(normalizedEmail: string): string {
  return crypto
    .createHmac("sha256", config.serverPepper)
    .update(`decoy-salt:${normalizedEmail}`)
    .digest("base64");
}

function getTotpKeyBytes(): Buffer {
  return crypto.createHash("sha256").update(config.totpEncryptionKey).digest();
}

/** Encrypt a user's TOTP secret at rest using server-side AES-256-GCM. */
export function encryptServerSecret(plaintext: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", getTotpKeyBytes(), iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    v: 1,
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ct: ciphertext.toString("base64"),
  });
}

/** Decrypt a user's TOTP secret stored at rest. */
export function decryptServerSecret(envelopeJson: string): string {
  const env = JSON.parse(envelopeJson) as { v: number; iv: string; tag: string; ct: string };
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    getTotpKeyBytes(),
    Buffer.from(env.iv, "base64")
  );
  decipher.setAuthTag(Buffer.from(env.tag, "base64"));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(env.ct, "base64")),
    decipher.final(),
  ]);
  return plain.toString("utf8");
}

/** Generate human-readable one-time 2FA recovery codes (e.g., "A3F9-K2M8"). */
export function generateRecoveryCodes(count: number = 8): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const raw = crypto.randomBytes(4).toString("hex").toUpperCase();
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}`);
  }
  return codes;
}

/** Compute SHA-1 hex digest for server-side k-Anonymity breach demo seed indexing. */
export function sha1HexUpper(input: string): string {
  return crypto.createHash("sha1").update(input, "utf8").digest("hex").toUpperCase();
}
