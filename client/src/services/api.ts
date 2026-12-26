import type { AuthUser } from "../types/vault";

export class ApiError extends Error {
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const API_BASE = (import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/$/, "") ?? "";

async function requestJson<T>(
  path: string,
  options: RequestInit & { token?: string | null } = {}
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (options.token) {
    headers.set("Authorization", `Bearer ${options.token}`);
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  const data = (await response.json().catch(() => ({}))) as { error?: string } & T;
  if (!response.ok) {
    throw new ApiError(data.error ?? `Request failed (${response.status})`, response.status);
  }
  return data;
}

export interface SaltResponse {
  salt: string;
  iterations: number;
}

export interface RegisterResponse {
  token: string;
  user: AuthUser;
}

export type LoginResponse =
  | { requires2FA: true; tempToken: string }
  | { requires2FA: false; token: string; user: AuthUser };

export interface VaultFetchResponse {
  encryptedVault: string | null;
  version: number;
  updatedAt: string | null;
}

export interface VaultSaveResponse {
  version: number;
  updatedAt: string;
}

export interface TwoFactorSetupResponse {
  secret: string;
  otpauthUrl: string;
  qrCodeDataUrl: string;
}

export interface TwoFactorVerifySetupResponse {
  enabled: boolean;
  recoveryCodes: string[];
}

export interface BreachRangeResponse {
  prefix: string;
  matches: Array<{ suffix: string; sources: string[] }>;
  totalChecked: number;
  datasetNote: string;
}

export const api = {
  getSalt(email: string): Promise<SaltResponse> {
    return requestJson<SaltResponse>(`/auth/salt?email=${encodeURIComponent(email.trim().toLowerCase())}`);
  },

  register(payload: {
    email: string;
    authKey: string;
    salt: string;
    iterations: number;
  }): Promise<RegisterResponse> {
    return requestJson<RegisterResponse>("/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  login(payload: { email: string; authKey: string }): Promise<LoginResponse> {
    return requestJson<LoginResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  verifyTwoFactorLogin(tempToken: string, code: string): Promise<{ token: string; user: AuthUser }> {
    return requestJson("/auth/2fa/login", {
      method: "POST",
      token: tempToken,
      body: JSON.stringify({ code }),
    });
  },

  getMe(token: string): Promise<{ user: AuthUser }> {
    return requestJson("/auth/me", { token });
  },

  setupTwoFactor(token: string): Promise<TwoFactorSetupResponse> {
    return requestJson("/auth/2fa/setup", { method: "POST", token });
  },

  verifyTwoFactorSetup(token: string, code: string): Promise<TwoFactorVerifySetupResponse> {
    return requestJson("/auth/2fa/verify-setup", {
      method: "POST",
      token,
      body: JSON.stringify({ code }),
    });
  },

  disableTwoFactor(token: string, authKey: string, code: string): Promise<{ enabled: boolean }> {
    return requestJson("/auth/2fa/disable", {
      method: "POST",
      token,
      body: JSON.stringify({ authKey, code }),
    });
  },

  getVault(token: string): Promise<VaultFetchResponse> {
    return requestJson("/vault", { token });
  },

  putVault(
    token: string,
    payload: { encryptedVault: string; expectedVersion?: number }
  ): Promise<VaultSaveResponse> {
    return requestJson("/vault", {
      method: "PUT",
      token,
      body: JSON.stringify(payload),
    });
  },

  queryUsernameBreachRange(prefix: string): Promise<BreachRangeResponse> {
    return requestJson(`/breach/range/${encodeURIComponent(prefix.toUpperCase())}`);
  },
};
