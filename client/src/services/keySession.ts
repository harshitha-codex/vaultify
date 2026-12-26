/**
 * Ephemeral In-Memory Key Session Holder
 * --------------------------------------
 * Keeps the non-extractable AES-256-GCM `CryptoKey` and session JWT strictly
 * in JS heap memory — NEVER written to localStorage, sessionStorage, cookies,
 * or IndexedDB. Cleared immediately on auto-lock or logout.
 */

let inMemoryEncryptionKey: CryptoKey | null = null;
let inMemoryToken: string | null = null;
let inMemorySalt: string | null = null;
let inMemoryIterations: number | null = null;

export function setEncryptionKey(key: CryptoKey): void {
  inMemoryEncryptionKey = key;
}

export function getEncryptionKey(): CryptoKey | null {
  return inMemoryEncryptionKey;
}

export function clearEncryptionKey(): void {
  inMemoryEncryptionKey = null;
}

export function setSessionToken(token: string): void {
  inMemoryToken = token;
}

export function getSessionToken(): string | null {
  return inMemoryToken;
}

export function setKdfParams(salt: string, iterations: number): void {
  inMemorySalt = salt;
  inMemoryIterations = iterations;
}

export function getKdfParams(): { salt: string; iterations: number } | null {
  if (!inMemorySalt || !inMemoryIterations) return null;
  return { salt: inMemorySalt, iterations: inMemoryIterations };
}

/** Wipe key only (keeps JWT + KDF metadata so user can quickly unlock with Master Password). */
export function lockKeySession(): void {
  inMemoryEncryptionKey = null;
}

/** Full wipe on logout — removes encryption key, JWT, and KDF metadata from memory. */
export function clearAllKeySession(): void {
  inMemoryEncryptionKey = null;
  inMemoryToken = null;
  inMemorySalt = null;
  inMemoryIterations = null;
}
