import { afterEach, beforeEach, describe, expect, it } from "vitest";
import request from "supertest";
import { createApp } from "../app.js";
import { config } from "../config.js";
import { SqliteAdapter } from "../db/sqliteAdapter.js";
import { issueToken } from "../middleware/security.js";

const SAMPLE_SALT = Buffer.alloc(32, 7).toString("base64");
const SAMPLE_AUTH_KEY = Buffer.alloc(32, 9).toString("base64");
const SAMPLE_ENVELOPE = JSON.stringify({
  version: 1,
  alg: "AES-256-GCM",
  iv: Buffer.alloc(12, 3).toString("base64"),
  ciphertext: Buffer.from("fake-encrypted-ciphertext-tag").toString("base64"),
});

describe("Phase 2: Dumb Server Auth & Vault API", () => {
  let db: SqliteAdapter;
  let app: ReturnType<typeof createApp>;

  beforeEach(async () => {
    db = new SqliteAdapter(":memory:");
    await db.init();
    app = createApp(db);
  });

  afterEach(async () => {
    await db.close();
  });

  it("reports healthy status with sqlite storage", async () => {
    const res = await request(app).get("/health");
    expect(res.status).toBe(200);
    expect(res.body.status).toBe("ok");
    expect(res.body.storage).toBe("sqlite");
  });

  it("returns deterministic decoy salt for unknown emails (anti-enumeration)", async () => {
    const r1 = await request(app).get("/auth/salt?email=ghost@example.com");
    const r2 = await request(app).get("/auth/salt?email=ghost@example.com");
    const r3 = await request(app).get("/auth/salt?email=other@example.com");
    expect(r1.status).toBe(200);
    expect(r1.body.salt).toBe(r2.body.salt);
    expect(r1.body.salt).not.toBe(r3.body.salt);
  });

  it("refuses any payload containing masterPassword or password", async () => {
    const reg = await request(app).post("/auth/register").send({
      email: "alice@example.com",
      masterPassword: "do-not-send-this!",
      authKey: SAMPLE_AUTH_KEY,
      salt: SAMPLE_SALT,
      iterations: 310_000,
    });
    expect(reg.status).toBe(400);
    expect(reg.body.error).toMatch(/Zero-knowledge violation/i);
  });

  it("registers, hashes authKey with scrypt, logs in, and stores/retrieves opaque encrypted vault blob", async () => {
    // Register
    const regRes = await request(app).post("/auth/register").send({
      email: "alice@example.com",
      authKey: SAMPLE_AUTH_KEY,
      salt: SAMPLE_SALT,
      iterations: 310_000,
    });
    expect(regRes.status).toBe(201);
    expect(regRes.body.token).toBeTruthy();

    // Ensure raw authKey is NEVER stored in the DB
    const storedUser = await db.findUserByEmail("alice@example.com");
    expect(storedUser).not.toBeNull();
    expect(storedUser!.authKeyHash).not.toBe(SAMPLE_AUTH_KEY);
    expect(storedUser!.authKeyHash.startsWith("scrypt$")).toBe(true);

    // Fetch salt returns real salt
    const saltRes = await request(app).get("/auth/salt?email=alice@example.com");
    expect(saltRes.status).toBe(200);
    expect(saltRes.body.salt).toBe(SAMPLE_SALT);
    expect(saltRes.body.iterations).toBe(310_000);

    // Wrong authKey rejected
    const badLogin = await request(app).post("/auth/login").send({
      email: "alice@example.com",
      authKey: Buffer.alloc(32, 1).toString("base64"),
    });
    expect(badLogin.status).toBe(401);

    // Correct authKey returns JWT
    const loginRes = await request(app).post("/auth/login").send({
      email: "alice@example.com",
      authKey: SAMPLE_AUTH_KEY,
    });
    expect(loginRes.status).toBe(200);
    expect(loginRes.body.requires2FA).toBe(false);
    const token = loginRes.body.token as string;

    // Initial vault is empty
    const emptyVault = await request(app)
      .get("/vault")
      .set("Authorization", `Bearer ${token}`);
    expect(emptyVault.status).toBe(200);
    expect(emptyVault.body.encryptedVault).toBeNull();
    expect(emptyVault.body.version).toBe(0);

    // Reject plaintext/invalid vault envelope
    const badPut = await request(app)
      .put("/vault")
      .set("Authorization", `Bearer ${token}`)
      .send({ encryptedVault: JSON.stringify({ password: "plaintext-forbidden" }) });
    expect(badPut.status).toBe(400);

    // Store encrypted blob
    const putRes = await request(app)
      .put("/vault")
      .set("Authorization", `Bearer ${token}`)
      .send({ encryptedVault: SAMPLE_ENVELOPE, expectedVersion: 0 });
    expect(putRes.status).toBe(200);
    expect(putRes.body.version).toBe(1);

    // Retrieve identical encrypted blob
    const getRes = await request(app)
      .get("/vault")
      .set("Authorization", `Bearer ${token}`);
    expect(getRes.status).toBe(200);
    expect(getRes.body.encryptedVault).toBe(SAMPLE_ENVELOPE);
    expect(getRes.body.version).toBe(1);

    // Stale optimistic concurrency version triggers 409 Conflict
    const conflictRes = await request(app)
      .put("/vault")
      .set("Authorization", `Bearer ${token}`)
      .send({ encryptedVault: SAMPLE_ENVELOPE, expectedVersion: 0 });
    expect(conflictRes.status).toBe(409);
  });

  it("rejects unauthenticated and pending_2fa tokens on /vault", async () => {
    const noAuth = await request(app).get("/vault");
    expect(noAuth.status).toBe(401);

    const pendingToken = issueToken({
      sub: "user-123",
      email: "alice@example.com",
      purpose: "pending_2fa",
    });
    const pendingRes = await request(app)
      .get("/vault")
      .set("Authorization", `Bearer ${pendingToken}`);
    expect(pendingRes.status).toBe(401);
  });

  it("enforces HTTPS when enforceHttps is enabled", async () => {
    const previous = config.enforceHttps;
    config.enforceHttps = true;
    try {
      const httpRes = await request(app).get("/auth/salt?email=a@b.com");
      expect(httpRes.status).toBe(403);
      expect(httpRes.body.error).toMatch(/HTTPS\/TLS/i);

      const httpsRes = await request(app)
        .get("/auth/salt?email=a@b.com")
        .set("X-Forwarded-Proto", "https");
      expect(httpsRes.status).toBe(200);
    } finally {
      config.enforceHttps = previous;
    }
  });
});
