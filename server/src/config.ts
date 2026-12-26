import crypto from "node:crypto";
import path from "node:path";
import dotenv from "dotenv";

dotenv.config();

const isProduction = process.env.NODE_ENV === "production";

function resolveSecret(name: string): string {
  const value = process.env[name];
  if (value && value.length >= 32) {
    return value;
  }
  if (isProduction) {
    throw new Error(`Missing or weak required production secret: ${name} (must be >= 32 chars).`);
  }
  // Ephemeral dev fallback when no .env is configured (never used in production)
  return crypto.createHash("sha256").update(`vaultify-dev-${name}`).digest("hex");
}

export const config = {
  port: Number(process.env.PORT ?? 4000),
  nodeEnv: process.env.NODE_ENV ?? "development",
  isProduction,
  corsOrigins: (process.env.CORS_ORIGIN ?? "http://localhost:5173")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean),
  enforceHttps: process.env.ENFORCE_HTTPS === "true" || isProduction,
  trustProxy: process.env.TRUST_PROXY !== "false",
  jwtSecret: resolveSecret("JWT_SECRET"),
  serverPepper: resolveSecret("SERVER_PEPPER"),
  totpEncryptionKey: resolveSecret("TOTP_ENCRYPTION_KEY"),
  jwtExpiresIn: process.env.JWT_EXPIRES_IN ?? "1h",
  pending2faExpiresIn: process.env.PENDING_2FA_EXPIRES_IN ?? "5m",
  databaseUrl: process.env.DATABASE_URL?.trim() || undefined,
  sqliteDbPath: process.env.SQLITE_DB_PATH
    ? path.resolve(process.env.SQLITE_DB_PATH)
    : path.resolve(process.cwd(), "data", "vaultify.db"),
  maxVaultBytes: Number(process.env.MAX_VAULT_BYTES ?? 5 * 1024 * 1024),
  defaultKdfIterations: 310_000,
  minKdfIterations: 100_000,
};
