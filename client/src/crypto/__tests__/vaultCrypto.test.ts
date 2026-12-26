import { describe, expect, it } from "vitest";
import {
  CRYPTO_DEFAULTS,
  base64ToBytes,
  decrypt,
  decryptVaultBlob,
  deriveKey,
  deriveKeys,
  encrypt,
  encryptVaultBlob,
  generateSalt,
  isValidEnvelope,
  sha1Hex,
} from "../vaultCrypto";

const TEST_ITERATIONS = 100_000;

describe("Phase 1: Vaultify Web Crypto Library", () => {
  it("generates unique 256-bit salts", () => {
    const saltA = generateSalt();
    const saltB = generateSalt();
    expect(saltA).not.toBe(saltB);
    expect(base64ToBytes(saltA).byteLength).toBe(CRYPTO_DEFAULTS.SALT_LENGTH_BYTES);
  });

  it("rejects weak PBKDF2 iteration counts below 100,000", async () => {
    const salt = generateSalt();
    await expect(deriveKeys("MasterPass!123", salt, 50_000)).rejects.toThrow(
      /iteration count/i
    );
  });

  it("rejects empty master passwords and short salts", async () => {
    const salt = generateSalt();
    await expect(deriveKeys("", salt, TEST_ITERATIONS)).rejects.toThrow(/empty/i);
    await expect(deriveKeys("StrongPass!9", "c2hvcnQ=", TEST_ITERATIONS)).rejects.toThrow(
      /at least 16 bytes/i
    );
  });

  it("derives deterministic yet salt-dependent keys with non-extractable encryptionKey", async () => {
    const salt1 = generateSalt();
    const salt2 = generateSalt();
    const password = "Correct-Horse-Battery-Staple!2026";

    const k1a = await deriveKeys(password, salt1, TEST_ITERATIONS);
    const k1b = await deriveKeys(password, salt1, TEST_ITERATIONS);
    const k2 = await deriveKeys(password, salt2, TEST_ITERATIONS);

    // Deterministic for same password + salt
    expect(k1a.authKey).toBe(k1b.authKey);
    // Unique across salts
    expect(k1a.authKey).not.toBe(k2.authKey);
    // Auth key is 256 bits (32 bytes)
    expect(base64ToBytes(k1a.authKey).byteLength).toBe(32);
    // Encryption key MUST be non-extractable
    expect(k1a.encryptionKey.extractable).toBe(false);
    expect(k1a.encryptionKey.algorithm).toMatchObject({ name: "AES-GCM", length: 256 });
    await expect(crypto.subtle.exportKey("raw", k1a.encryptionKey)).rejects.toThrow();
  });

  it("encrypts and decrypts a dummy JSON vault accurately using AES-256-GCM", async () => {
    const salt = generateSalt();
    const encryptionKey = await deriveKey("Tr0ub4dor&3-Master", salt, TEST_ITERATIONS);

    const dummyVault = {
      entries: [
        {
          id: "1",
          title: "GitHub",
          username: "alice@example.com",
          password: "s3cr3t!Password#99",
          url: "https://github.com",
          notes: "Hardware key + TOTP enabled",
        },
        {
          id: "2",
          title: "Bank",
          username: "alice_fin",
          password: "V3ry$tr0ngBankPass!",
        },
      ],
    };

    const blob = await encryptVaultBlob(dummyVault, encryptionKey, {
      aad: "vaultify:vault:v1",
    });

    // Sanity check: encrypted blob must contain NO plaintext secrets
    expect(blob).not.toContain("s3cr3t!Password#99");
    expect(blob).not.toContain("alice@example.com");
    expect(blob).not.toContain("GitHub");

    const parsed = JSON.parse(blob);
    expect(isValidEnvelope(parsed)).toBe(true);
    expect(parsed.alg).toBe("AES-256-GCM");
    expect(parsed.version).toBe(1);
    expect(base64ToBytes(parsed.iv).byteLength).toBe(12);

    const decrypted = await decryptVaultBlob<typeof dummyVault>(blob, encryptionKey);
    expect(decrypted).toEqual(dummyVault);
  });

  it("generates fresh IVs per encryption so identical plaintexts produce distinct ciphertexts", async () => {
    const salt = generateSalt();
    const key = await deriveKey("UniqueIvTest!2026", salt, TEST_ITERATIONS);

    const env1 = await encrypt("same secret payload", key);
    const env2 = await encrypt("same secret payload", key);

    expect(env1.iv).not.toBe(env2.iv);
    expect(env1.ciphertext).not.toBe(env2.ciphertext);
  });

  it("rejects decryption with the wrong master password", async () => {
    const salt = generateSalt();
    const rightKey = await deriveKey("RightPassword!123", salt, TEST_ITERATIONS);
    const wrongKey = await deriveKey("WrongPassword!123", salt, TEST_ITERATIONS);

    const envelope = await encrypt("confidential vault data", rightKey);
    await expect(decrypt(envelope, wrongKey)).rejects.toThrow(/Decryption failed/i);
  });

  it("detects ciphertext, IV, and AAD tampering via AES-GCM auth tag", async () => {
    const salt = generateSalt();
    const key = await deriveKey("IntegrityCheck!123", salt, TEST_ITERATIONS);
    const envelope = await encrypt("important entry", key, { aad: "vaultify:v1" });

    // Flip a byte in ciphertext
    const ctBytes = base64ToBytes(envelope.ciphertext);
    ctBytes[0] ^= 0xff;
    const tamperedCt = {
      ...envelope,
      ciphertext: btoa(String.fromCharCode(...ctBytes)),
    };
    await expect(decrypt(tamperedCt, key)).rejects.toThrow(/Decryption failed/i);

    // Tamper with AAD
    const tamperedAad = {
      ...envelope,
      aad: btoa("vaultify:v2"),
    };
    await expect(decrypt(tamperedAad, key)).rejects.toThrow(/Decryption failed/i);

    // Tamper with IV
    const ivBytes = base64ToBytes(envelope.iv);
    ivBytes[0] ^= 0x01;
    const tamperedIv = {
      ...envelope,
      iv: btoa(String.fromCharCode(...ivBytes)),
    };
    await expect(decrypt(tamperedIv, key)).rejects.toThrow(/Decryption failed/i);
  });

  it("produces standard uppercase SHA-1 digests for k-Anonymity", async () => {
    // Well-known test vector: SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    expect(await sha1Hex("password")).toBe("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
  });
});
