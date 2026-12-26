import {
  CRYPTO_DEFAULTS,
  decryptVaultBlob,
  deriveKeys,
  encryptVaultBlob,
  generateSalt,
} from "./vaultCrypto.ts";

/**
 * Standalone Phase 1 demo: derives Encryption Key & Auth Key from a dummy
 * Master Password and encrypts/decrypts a dummy JSON vault locally using Web Crypto.
 * (No real secrets — purely synthetic demo data.)
 */
async function runPhase1Demo() {
  const masterPassword = "Demo-Master-Password!2026";
  const salt = generateSalt();

  console.log("=== Vaultify Phase 1: Cryptographic Foundation Demo ===");
  console.log(`KDF: PBKDF2-HMAC-SHA256 (${CRYPTO_DEFAULTS.PBKDF2_ITERATIONS} iterations) -> HKDF-SHA256`);

  const start = performance.now();
  const { encryptionKey, authKey } = await deriveKeys(masterPassword, salt);
  const elapsedMs = (performance.now() - start).toFixed(1);

  console.log(`Key derivation completed in ${elapsedMs} ms`);
  console.log(`Encryption Key extractable?: ${encryptionKey.extractable} (must be false)`);
  console.log(`Auth Key length: ${Buffer.from(authKey, "base64").byteLength * 8} bits (sent to server)`);

  const dummyVault = {
    owner: "demo@vaultify.local",
    entries: [
      { id: "demo-1", title: "Example Service", username: "demo_user", password: "Sample!Password#1" },
    ],
  };

  const encryptedBlob = await encryptVaultBlob(dummyVault, encryptionKey, {
    aad: "vaultify:phase1-demo",
  });
  console.log("\nEncrypted JSON blob (what the dumb server stores):");
  console.log(encryptedBlob);

  const decrypted = await decryptVaultBlob<typeof dummyVault>(encryptedBlob, encryptionKey);
  console.log("\nDecrypted locally matches original?:", JSON.stringify(decrypted) === JSON.stringify(dummyVault));
}

runPhase1Demo().catch((err) => {
  console.error(err);
  process.exit(1);
});
