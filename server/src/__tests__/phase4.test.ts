import crypto from "node:crypto";
import { authenticator } from "otplib";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../app.js";
import { SqliteAdapter } from "../db/sqliteAdapter.js";
import { createBreachRouter } from "../routes/breach.js";
import { createTwoFactorRouter } from "../routes/twoFactor.js";

const SAMPLE_SALT = Buffer.alloc(32, 11).toString("base64");
const SAMPLE_AUTH_KEY = Buffer.alloc(32, 13).toString("base64");

describe("Phase 4: TOTP 2FA & k-Anonymity Breach Range API", () => {
  let db: SqliteAdapter;
  let app: ReturnType<typeof createApp>;

  beforeEach(async () => {
    db = new SqliteAdapter(":memory:");
    await db.init();
    app = createApp(db, {
      mountExtraRoutes(expressApp, database) {
        expressApp.use("/auth/2fa", createTwoFactorRouter(database));
        expressApp.use("/breach", createBreachRouter());
      },
    });
  });

  afterEach(async () => {
    await db.close();
  });

  it("enforces TOTP 2FA on login before granting access to /vault and supports single-use recovery codes", async () => {
    // 1. Register user
    const reg = await request(app).post("/auth/register").send({
      email: "secure@example.com",
      authKey: SAMPLE_AUTH_KEY,
      salt: SAMPLE_SALT,
      iterations: 310_000,
    });
    const sessionToken = reg.body.token as string;

    // 2. Start 2FA setup
    const setup = await request(app)
      .post("/auth/2fa/setup")
      .set("Authorization", `Bearer ${sessionToken}`);
    expect(setup.status).toBe(200);
    expect(setup.body.secret).toBeTruthy();
    expect(setup.body.qrCodeDataUrl).toMatch(/^data:image\/png;base64,/);

    const secret = setup.body.secret as string;

    // 3. Reject invalid code during verification
    const badVerify = await request(app)
      .post("/auth/2fa/verify-setup")
      .set("Authorization", `Bearer ${sessionToken}`)
      .send({ code: "000000" });
    expect(badVerify.status).toBe(401);

    // 4. Confirm with real TOTP code
    const validCode = authenticator.generate(secret);
    const verify = await request(app)
      .post("/auth/2fa/verify-setup")
      .set("Authorization", `Bearer ${sessionToken}`)
      .send({ code: validCode });
    expect(verify.status).toBe(200);
    expect(verify.body.enabled).toBe(true);
    expect(verify.body.recoveryCodes).toHaveLength(8);
    const recoveryCode = verify.body.recoveryCodes[0] as string;

    // Confirm TOTP secret is encrypted at rest in DB (never plaintext)
    const userRecord = await db.findUserByEmail("secure@example.com");
    expect(userRecord?.totpSecretEnc).toBeTruthy();
    expect(userRecord?.totpSecretEnc).not.toContain(secret);

    // 5. Login with stolen Auth Key -> MUST require 2FA and return only pending_2fa tempToken
    const login = await request(app).post("/auth/login").send({
      email: "secure@example.com",
      authKey: SAMPLE_AUTH_KEY,
    });
    expect(login.status).toBe(200);
    expect(login.body.requires2FA).toBe(true);
    const tempToken = login.body.tempToken as string;

    // 6. Attempt to download /vault with tempToken -> BLOCKED (401)
    const blockedVault = await request(app)
      .get("/vault")
      .set("Authorization", `Bearer ${tempToken}`);
    expect(blockedVault.status).toBe(401);

    // 7. Complete 2FA login using TOTP code -> full session JWT granted
    const login2fa = await request(app)
      .post("/auth/2fa/login")
      .set("Authorization", `Bearer ${tempToken}`)
      .send({ code: authenticator.generate(secret) });
    expect(login2fa.status).toBe(200);
    const fullToken = login2fa.body.token as string;

    // 8. Access /vault succeeds with full session JWT
    const vaultRes = await request(app)
      .get("/vault")
      .set("Authorization", `Bearer ${fullToken}`);
    expect(vaultRes.status).toBe(200);

    // 9. Recovery code works ONCE, then is rejected
    const loginAgain = await request(app).post("/auth/login").send({
      email: "secure@example.com",
      authKey: SAMPLE_AUTH_KEY,
    });
    const recOk = await request(app)
      .post("/auth/2fa/login")
      .set("Authorization", `Bearer ${loginAgain.body.tempToken}`)
      .send({ code: recoveryCode });
    expect(recOk.status).toBe(200);

    const recReuse = await request(app)
      .post("/auth/2fa/login")
      .set("Authorization", `Bearer ${loginAgain.body.tempToken}`)
      .send({ code: recoveryCode });
    expect(recReuse.status).toBe(401);
  });

  it("serves k-Anonymity SHA-1 prefix buckets and rejects invalid prefixes", async () => {
    const badPrefix = await request(app).get("/breach/range/not-hex");
    expect(badPrefix.status).toBe(400);

    const fullHash = crypto
      .createHash("sha1")
      .update("alice@example.com")
      .digest("hex")
      .toUpperCase();
    const prefix = fullHash.slice(0, 5);
    const suffix = fullHash.slice(5);

    const res = await request(app).get(`/breach/range/${prefix}`);
    expect(res.status).toBe(200);
    expect(res.body.prefix).toBe(prefix);
    expect(res.body.matches.length).toBeGreaterThanOrEqual(6);
    const found = res.body.matches.find((m: { suffix: string }) => m.suffix === suffix);
    expect(found).toBeTruthy();
    expect(found.sources.length).toBeGreaterThan(0);
  });
});
