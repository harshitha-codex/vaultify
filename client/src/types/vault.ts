export type VaultCategory = "Logins" | "Finance" | "Work" | "Social" | "Developer" | "Other";

export interface VaultEntry {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  category: VaultCategory;
  createdAt: string;
  updatedAt: string;
}

export interface VaultPayload {
  schemaVersion: 1;
  entries: VaultEntry[];
  updatedAt: string;
}

export interface AuthUser {
  id: string;
  email: string;
  totpEnabled: boolean;
  kdfIterations: number;
  recoveryCodesRemaining?: number;
}

export interface BreachCheckResult {
  entryId: string;
  title: string;
  username: string;
  usernameBreached: boolean;
  usernameBreachSources: string[];
  usernamePrefix: string;
  usernameRangeCount: number;
  passwordBreached: boolean;
  passwordBreachCount: number;
  passwordPrefix: string;
  passwordStatus: "checked" | "skipped" | "error";
  passwordSource: "HIBP Range API (live k-Anonymity)" | "Offline";
}
