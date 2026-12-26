import { config } from "../config.js";
import { PostgresAdapter } from "./postgresAdapter.js";
import { SqliteAdapter } from "./sqliteAdapter.js";
import type { DatabaseAdapter } from "./types.js";

export function createDatabaseAdapter(overrideSqlitePath?: string): DatabaseAdapter {
  if (overrideSqlitePath) {
    return new SqliteAdapter(overrideSqlitePath);
  }
  if (config.databaseUrl) {
    return new PostgresAdapter(config.databaseUrl);
  }
  return new SqliteAdapter(config.sqliteDbPath);
}

export type { DatabaseAdapter, UserRecord, VaultRecord } from "./types.js";
