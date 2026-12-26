import fs from "node:fs";
import path from "node:path";
import pg from "pg";
import type {
  CreateUserInput,
  DatabaseAdapter,
  UpdateVaultResult,
  UserRecord,
  VaultRecord,
} from "./types.js";

const { Pool } = pg;

/**
 * Production PostgreSQL adapter using `pg`.
 * Automatically activates when `DATABASE_URL` is configured.
 */
export class PostgresAdapter implements DatabaseAdapter {
  readonly kind = "postgres" as const;
  private readonly pool: pg.Pool;

  constructor(databaseUrl: string) {
    this.pool = new Pool({ connectionString: databaseUrl });
  }

  async init(): Promise<void> {
    const schemaPath = path.resolve(process.cwd(), "db", "schema.sql");
    if (fs.existsSync(schemaPath)) {
      const sql = fs.readFileSync(schemaPath, "utf8");
      await this.pool.query(sql);
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  private mapUser(row: Record<string, unknown>): UserRecord {
    return {
      id: String(row.id),
      email: String(row.email),
      kdfSalt: String(row.kdf_salt),
      kdfIterations: Number(row.kdf_iterations),
      authKeyHash: String(row.auth_key_hash),
      totpEnabled: Boolean(row.totp_enabled),
      totpSecretEnc: row.totp_secret_enc ? String(row.totp_secret_enc) : null,
      totpPendingEnc: row.totp_pending_enc ? String(row.totp_pending_enc) : null,
      recoveryHashes: row.recovery_hashes
        ? (JSON.parse(String(row.recovery_hashes)) as string[])
        : [],
      createdAt: new Date(String(row.created_at)).toISOString(),
      updatedAt: new Date(String(row.updated_at)).toISOString(),
    };
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const res = await this.pool.query("SELECT * FROM users WHERE email = $1", [email]);
    return res.rows[0] ? this.mapUser(res.rows[0]) : null;
  }

  async findUserById(id: string): Promise<UserRecord | null> {
    const res = await this.pool.query("SELECT * FROM users WHERE id = $1", [id]);
    return res.rows[0] ? this.mapUser(res.rows[0]) : null;
  }

  async createUser(input: CreateUserInput): Promise<UserRecord> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const userRes = await client.query(
        `INSERT INTO users (id, email, kdf_salt, kdf_iterations, auth_key_hash)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *`,
        [input.id, input.email, input.kdfSalt, input.kdfIterations, input.authKeyHash]
      );
      await client.query(
        `INSERT INTO vaults (user_id, encrypted_blob, version)
         VALUES ($1, NULL, 0)`,
        [input.id]
      );
      await client.query("COMMIT");
      return this.mapUser(userRes.rows[0]);
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async setPendingTotpSecret(userId: string, secretEnc: string | null): Promise<void> {
    await this.pool.query(
      "UPDATE users SET totp_pending_enc = $1, updated_at = NOW() WHERE id = $2",
      [secretEnc, userId]
    );
  }

  async enableTotp(userId: string, secretEnc: string, recoveryHashes: string[]): Promise<void> {
    await this.pool.query(
      `UPDATE users
       SET totp_enabled = TRUE, totp_secret_enc = $1, totp_pending_enc = NULL, recovery_hashes = $2, updated_at = NOW()
       WHERE id = $3`,
      [secretEnc, JSON.stringify(recoveryHashes), userId]
    );
  }

  async disableTotp(userId: string): Promise<void> {
    await this.pool.query(
      `UPDATE users
       SET totp_enabled = FALSE, totp_secret_enc = NULL, totp_pending_enc = NULL, recovery_hashes = NULL, updated_at = NOW()
       WHERE id = $1`,
      [userId]
    );
  }

  async updateRecoveryHashes(userId: string, recoveryHashes: string[]): Promise<void> {
    await this.pool.query(
      "UPDATE users SET recovery_hashes = $1, updated_at = NOW() WHERE id = $2",
      [JSON.stringify(recoveryHashes), userId]
    );
  }

  async getVault(userId: string): Promise<VaultRecord | null> {
    const res = await this.pool.query("SELECT * FROM vaults WHERE user_id = $1", [userId]);
    if (!res.rows[0]) return null;
    const row = res.rows[0];
    return {
      userId: String(row.user_id),
      encryptedBlob: row.encrypted_blob !== null ? String(row.encrypted_blob) : null,
      version: Number(row.version),
      updatedAt: new Date(String(row.updated_at)).toISOString(),
    };
  }

  async saveVault(
    userId: string,
    encryptedBlob: string,
    expectedVersion?: number
  ): Promise<UpdateVaultResult> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const currentRes = await client.query(
        "SELECT * FROM vaults WHERE user_id = $1 FOR UPDATE",
        [userId]
      );

      if (!currentRes.rows[0]) {
        const insertRes = await client.query(
          `INSERT INTO vaults (user_id, encrypted_blob, version, updated_at)
           VALUES ($1, $2, 1, NOW())
           RETURNING *`,
          [userId, encryptedBlob]
        );
        await client.query("COMMIT");
        const r = insertRes.rows[0];
        return {
          conflict: false,
          vault: {
            userId: String(r.user_id),
            encryptedBlob: String(r.encrypted_blob),
            version: Number(r.version),
            updatedAt: new Date(String(r.updated_at)).toISOString(),
          },
        };
      }

      const row = currentRes.rows[0];
      const currentVersion = Number(row.version);
      if (expectedVersion !== undefined && expectedVersion !== currentVersion) {
        await client.query("ROLLBACK");
        return {
          conflict: true,
          vault: {
            userId: String(row.user_id),
            encryptedBlob: row.encrypted_blob !== null ? String(row.encrypted_blob) : null,
            version: currentVersion,
            updatedAt: new Date(String(row.updated_at)).toISOString(),
          },
        };
      }

      const nextVersion = currentVersion + 1;
      const updateRes = await client.query(
        `UPDATE vaults
         SET encrypted_blob = $1, version = $2, updated_at = NOW()
         WHERE user_id = $3
         RETURNING *`,
        [encryptedBlob, nextVersion, userId]
      );
      await client.query("COMMIT");
      const r = updateRes.rows[0];
      return {
        conflict: false,
        vault: {
          userId: String(r.user_id),
          encryptedBlob: String(r.encrypted_blob),
          version: Number(r.version),
          updatedAt: new Date(String(r.updated_at)).toISOString(),
        },
      };
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }
}
