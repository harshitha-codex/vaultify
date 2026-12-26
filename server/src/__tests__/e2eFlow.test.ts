import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { authenticator } from "otplib";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import {
  decryptVaultBlob,
  deriveKeys,
  encryptVaultBlob,
  generateSalt,
  sha1Hex,
} from "../../../client/src/crypto/vaultCrypto.js";
import { generatePassword } from "../../../client/src/crypto/passwordGenerator.js";
import { createApp } from "../app.js";
import { SqliteAdapter } from "../db/sqliteAdapter.js";
import { createBreachRouter } from "../routes/breach.js";
import { createTwoFactorRouter } from "../routes/twoFactor.js";

describe("Full-Stack Zero-Knowledge E2E Flow (Client Crypto <-> Dumb Server <-> Disk SQLite)", () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "vaultify-e2e-"));
  const dbPath = path.join(tempDir, "vaultify.db");

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it("completes full lifecycle across server restart: register -> encrypt -> persist -> 2FA -> breach check -> decrypt", async () => {
    const email = "e2e-alice@vaultify.local";
    const masterPassword = "Correct-Horse-Battery-Staple!2026";
    const iterations = 100_000;

    // --- Boot Server Instance #1 ---
    let db = new SqliteAdapter(dbPath);
    await db.init();
    let app = createApp(db, {
      mountExtraRoutes(expressApp, database) {
        expressApp.use("/auth/2fa", createTwoFactorRouter(database));
        expressApp.use("/breach", createBreachRouter());
      },
    });

    // 1. Client derives keys locally (Master Password never leaves client)
    const salt = generateSalt();
    const regKeys = await deriveKeys(masterPassword, salt, iterations);

    // 2. Register with Auth Key only
    const regRes = await request(app).post("/auth/register").send({
      email,
      authKey: regKeys.authKey,
      salt,
      iterations,
    });
    expect(regRes.status).toBe(201);
    const token1 = regRes.body.token as string;

    // 3. Generate strong password client-side & encrypt full vault payload
    const generatedSecret = generatePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      excludeAmbiguous: false,
    });
    const vaultPayload = {
      schemaVersion: 1 as const,
      updatedAt: new Date().toISOString(),
      entries: [
        {
          id: "entry-1",
          title: "GitHub",
          username: "alice@example.com",
          password: generatedSecret,
          url: "https://github.com",
          notes: "E2E test account",
          category: "Developer" as const,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
      ],
    };

    const encryptedBlob = await encryptVaultBlob(vaultPayload, regKeys.encryptionKey, {
      aad: "vaultify:vault:v1",
    });

    // Confirm raw encrypted blob reveals ZERO plaintext
    expect(encryptedBlob).not.toContain("alice@example.com");
    expect(encryptedBlob).not.toContain("GitHub");
    expect(encryptedBlob).not.toContain(generatedSecret);

    const putRes = await request(app)
      .put("/vault")
      .set("Authorization", `Bearer ${token1}`)
      .send({ encryptedVault: encryptedBlob, expectedVersion: 0 });
    expect(putRes.status).toBe(200);
    expect(putRes.body.version).toBe(1);

    // 4. Enable TOTP 2FA on the account
    const setupRes = await request(app)
      .post("/auth/2fa/setup")
      .set("Authorization", `Bearer ${token1}`);
    expect(setupRes.status).toBe(200);
    const totpSecret = setupRes.body.secret as string;

    const verifyRes = await request(app)
      .post("/auth/2fa/verify-setup")
      .set("Authorization", `Bearer ${token1}`)
      .send({ code: authenticator.generate(totpSecret) });
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.enabled).toBe(true);

    // --- Simulate Full Server Restart (Persistence Check) ---
    await db.close();
    db = new SqliteAdapter(dbPath);
    await db.init();
    app = createApp(db, {
      mountExtraRoutes(expressApp, database) {
        expressApp.use("/auth/2fa", createTwoFactorRouter(database));
        expressApp.use("/breach", createBreachRouter());
      },
    });

    // 5. Login from a fresh browser session using only email + Master Password
    const saltRes = await request(app).get(`/auth/salt?email=${encodeURIComponent(email)}`);
    expect(saltRes.status).toBe(200);
    const loginKeys = await deriveKeys(
      masterPassword,
      saltRes.body.salt,
      saltRes.body.iterations
    );

    const loginRes = await request(app).post("/auth/login").send({
      email,
      authKey: loginKeys.authKey,
    });
    expect(loginRes.status).toBe(200);
    expect(loginRes.body.requires2FA).toBe(true);
    const tempToken = loginRes.body.tempToken as string;

    // 6. Verify vault download is BLOCKED before 2FA completes
    const blocked = await request(app)
      .get("/vault")
      .set("Authorization", `Bearer ${tempToken}`);
    expect(blocked.status).toBe(401);

    // 7. Complete TOTP 2FA challenge
    const twoFaRes = await request(app)
      .post("/auth/2fa/login")
      .set("Authorization", `Bearer ${tempToken}`)
      .send({ code: authenticator.generate(totpSecret) });
    expect(twoFaRes.status).toBe(200);
    const sessionToken = twoFaRes.body.token as string;

    // 8. Fetch encrypted blob and decrypt locally
    const fetched = await request(app)
      .get("/vault")
      .set("Authorization", `Bearer ${sessionToken}`);
    expect(fetched.status).toBe(200);
    expect(fetched.body.version).toBe(1);

    const decrypted = await decryptVaultBlob<typeof vaultPayload>(
      fetched.body.encryptedVault,
      loginKeys.encryptionKey
    );
    expect(decrypted.entries).toHaveLength(1);
    expect(decrypted.entries[0].password).toBe(generatedSecret);
    expect(decrypted.entries[0].username).toBe("alice@example.com");

    // 9. Run k-Anonymity username breach check (only 5-char SHA-1 prefix transmitted)
    const fullHash = await sha1Hex(decrypted.entries[0].username.toLowerCase());
    const prefix = fullHash.slice(0, 5);
    const suffix = fullHash.slice(5);
    const breachRes = await request(app).get(`/breach/range/${prefix}`);
    expect(breachRes.status).toBe(200);
    const match = breachRes.body.matches.find((m: { suffix: string }) => m.suffix === suffix);
    expect(match).toBeTruthy();
    expect(match.sources).toContain("DemoCombo2024");

    await db.close();
  });
});
