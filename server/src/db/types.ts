export interface UserRecord {
  id: string;
  email: string;
  kdfSalt: string;
  kdfIterations: number;
  authKeyHash: string;
  totpEnabled: boolean;
  totpSecretEnc: string | null;
  totpPendingEnc: string | null;
  recoveryHashes: string[]; // JSON-serialized array of scrypt hashes in DB
  createdAt: string;
  updatedAt: string;
}

export interface VaultRecord {
  userId: string;
  /** Versioned AES-256-GCM JSON envelope string (never plaintext). */
  encryptedBlob: string | null;
  version: number;
  updatedAt: string;
}

export interface CreateUserInput {
  id: string;
  email: string;
  kdfSalt: string;
  kdfIterations: number;
  authKeyHash: string;
}

export interface UpdateVaultResult {
  conflict: boolean;
  vault: VaultRecord;
}

export interface DatabaseAdapter {
  readonly kind: "sqlite" | "postgres";
  init(): Promise<void>;
  close(): Promise<void>;
  findUserByEmail(email: string): Promise<UserRecord | null>;
  findUserById(id: string): Promise<UserRecord | null>;
  createUser(input: CreateUserInput): Promise<UserRecord>;
  setPendingTotpSecret(userId: string, secretEnc: string | null): Promise<void>;
  enableTotp(userId: string, secretEnc: string, recoveryHashes: string[]): Promise<void>;
  disableTotp(userId: string): Promise<void>;
  updateRecoveryHashes(userId: string, recoveryHashes: string[]): Promise<void>;
  getVault(userId: string): Promise<VaultRecord | null>;
  saveVault(
    userId: string,
    encryptedBlob: string,
    expectedVersion?: number
  ): Promise<UpdateVaultResult>;
}
