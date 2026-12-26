import fs from "node:fs";
import path from "node:path";
import initSqlJs, { type Database, type SqlJsStatic } from "sql.js";
import type {
  CreateUserInput,
  DatabaseAdapter,
  UpdateVaultResult,
  UserRecord,
  VaultRecord,
} from "./types.js";

/**
 * Persistent SQLite adapter powered by `sql.js` (pure WebAssembly, zero native compilation).
 * Uses TEXT column for the encrypted vault blob so large vaults fit comfortably.
 * Pass `":memory:"` for isolated fast tests.
 */
export class SqliteAdapter implements DatabaseAdapter {
  readonly kind = "sqlite" as const;
  private sql: SqlJsStatic | null = null;
  private db: Database | null = null;
  private readonly filePath: string;

  constructor(filePath: string) {
    this.filePath = filePath;
  }

  async init(): Promise<void> {
    this.sql = await initSqlJs();
    if (this.filePath !== ":memory:" && fs.existsSync(this.filePath)) {
      const data = fs.readFileSync(this.filePath);
      this.db = new this.sql.Database(data);
    } else {
      this.db = new this.sql.Database();
    }

    this.db.run("PRAGMA foreign_keys = ON;");
    this.db.run(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        kdf_salt TEXT NOT NULL,
        kdf_iterations INTEGER NOT NULL,
        auth_key_hash TEXT NOT NULL,
        totp_enabled INTEGER NOT NULL DEFAULT 0,
        totp_secret_enc TEXT,
        totp_pending_enc TEXT,
        recovery_hashes TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS vaults (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        encrypted_blob TEXT,
        version INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
    `);
    this.persist();
  }

  async close(): Promise<void> {
    if (this.db) {
      this.persist();
      this.db.close();
      this.db = null;
    }
  }

  private getDb(): Database {
    if (!this.db) throw new Error("SQLite database not initialized.");
    return this.db;
  }

  private persist(): void {
    if (this.filePath === ":memory:" || !this.db) return;
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const bytes = this.db.export();
    // Atomic write-then-rename prevents corruption if process crashes mid-write
    const tmpPath = `${this.filePath}.tmp`;
    fs.writeFileSync(tmpPath, Buffer.from(bytes));
    fs.renameSync(tmpPath, this.filePath);
  }

  private mapUser(row: Record<string, unknown>): UserRecord {
    return {
      id: String(row.id),
      email: String(row.email),
      kdfSalt: String(row.kdf_salt),
      kdfIterations: Number(row.kdf_iterations),
      authKeyHash: String(row.auth_key_hash),
      totpEnabled: Boolean(Number(row.totp_enabled)),
      totpSecretEnc: row.totp_secret_enc ? String(row.totp_secret_enc) : null,
      totpPendingEnc: row.totp_pending_enc ? String(row.totp_pending_enc) : null,
      recoveryHashes: row.recovery_hashes
        ? (JSON.parse(String(row.recovery_hashes)) as string[])
        : [],
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  private queryOne(sql: string, params: (string | number | null)[]): Record<string, unknown> | null {
    const stmt = this.getDb().prepare(sql);
    try {
      stmt.bind(params);
      if (!stmt.step()) return null;
      return stmt.getAsObject();
    } finally {
      stmt.free();
    }
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const row = this.queryOne("SELECT * FROM users WHERE email = ?", [email]);
    return row ? this.mapUser(row) : null;
  }

  async findUserById(id: string): Promise<UserRecord | null> {
    const row = this.queryOne("SELECT * FROM users WHERE id = ?", [id]);
    return row ? this.mapUser(row) : null;
  }

  async createUser(input: CreateUserInput): Promise<UserRecord> {
    const db = this.getDb();
    const now = new Date().toISOString();
    db.run(
      `INSERT INTO users (id, email, kdf_salt, kdf_iterations, auth_key_hash, totp_enabled, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
      [input.id, input.email, input.kdfSalt, input.kdfIterations, input.authKeyHash, now, now]
    );
    db.run(
      `INSERT INTO vaults (user_id, encrypted_blob, version, updated_at)
       VALUES (?, NULL, 0, ?)`,
      [input.id, now]
    );
    this.persist();
    const user = await this.findUserById(input.id);
    if (!user) throw new Error("Failed to read created user.");
    return user;
  }

  async setPendingTotpSecret(userId: string, secretEnc: string | null): Promise<void> {
    const now = new Date().toISOString();
    this.getDb().run(
      "UPDATE users SET totp_pending_enc = ?, updated_at = ? WHERE id = ?",
      [secretEnc, now, userId]
    );
    this.persist();
  }

  async enableTotp(userId: string, secretEnc: string, recoveryHashes: string[]): Promise<void> {
    const now = new Date().toISOString();
    this.getDb().run(
      `UPDATE users
       SET totp_enabled = 1, totp_secret_enc = ?, totp_pending_enc = NULL, recovery_hashes = ?, updated_at = ?
       WHERE id = ?`,
      [secretEnc, JSON.stringify(recoveryHashes), now, userId]
    );
    this.persist();
  }

  async disableTotp(userId: string): Promise<void> {
    const now = new Date().toISOString();
    this.getDb().run(
      `UPDATE users
       SET totp_enabled = 0, totp_secret_enc = NULL, totp_pending_enc = NULL, recovery_hashes = NULL, updated_at = ?
       WHERE id = ?`,
      [now, userId]
    );
    this.persist();
  }

  async updateRecoveryHashes(userId: string, recoveryHashes: string[]): Promise<void> {
    const now = new Date().toISOString();
    this.getDb().run(
      "UPDATE users SET recovery_hashes = ?, updated_at = ? WHERE id = ?",
      [JSON.stringify(recoveryHashes), now, userId]
    );
    this.persist();
  }

  async getVault(userId: string): Promise<VaultRecord | null> {
    const row = this.queryOne("SELECT * FROM vaults WHERE user_id = ?", [userId]);
    if (!row) return null;
    return {
      userId: String(row.user_id),
      encryptedBlob: row.encrypted_blob !== null ? String(row.encrypted_blob) : null,
      version: Number(row.version),
      updatedAt: String(row.updated_at),
    };
  }

  async saveVault(
    userId: string,
    encryptedBlob: string,
    expectedVersion?: number
  ): Promise<UpdateVaultResult> {
    const current = await this.getVault(userId);
    const now = new Date().toISOString();

    if (!current) {
      this.getDb().run(
        "INSERT INTO vaults (user_id, encrypted_blob, version, updated_at) VALUES (?, ?, 1, ?)",
        [userId, encryptedBlob, now]
      );
      this.persist();
      return {
        conflict: false,
        vault: { userId, encryptedBlob, version: 1, updatedAt: now },
      };
    }

    if (expectedVersion !== undefined && expectedVersion !== current.version) {
      return { conflict: true, vault: current };
    }

    const nextVersion = current.version + 1;
    this.getDb().run(
      "UPDATE vaults SET encrypted_blob = ?, version = ?, updated_at = ? WHERE user_id = ?",
      [encryptedBlob, nextVersion, now, userId]
    );
    this.persist();
    return {
      conflict: false,
      vault: { userId, encryptedBlob, version: nextVersion, updatedAt: now },
    };
  }
}
