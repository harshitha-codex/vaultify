/**
 * k-Anonymity Breach Checker (Client-Side)
 * ----------------------------------------
 * Protects user privacy by hashing identifiers locally with SHA-1 and transmitting
 * ONLY the first 5 hexadecimal characters (the k-Anonymity prefix) to the lookup API.
 * Suffix comparison happens strictly inside the browser — no plaintext username or
 * password ever leaves the device.
 *
 *  • Passwords: Queries the live Have I Been Pwned Pwned Passwords Range API
 *    (`https://api.pwnedpasswords.com/range/{prefix}`), free and unauthenticated.
 *  • Usernames / Emails: Queries Vaultify's k-Anonymity prefix directory
 *    (`/breach/range/{prefix}`), demonstrating the exact same privacy-preserving
 *    protocol without exposing stored usernames to third parties.
 */

import { api } from "../services/api";
import type { BreachCheckResult, VaultEntry } from "../types/vault";
import { sha1Hex } from "./vaultCrypto";

const HIBP_PASSWORD_RANGE_URL = "https://api.pwnedpasswords.com/range/";

/** Parse HIBP plaintext range response (`SUFFIX:COUNT` lines) and match locally. */
export function parseHibpRangeResponse(body: string, fullHash: string): number {
  const targetSuffix = fullHash.slice(5).toUpperCase();
  const lines = body.split(/\r?\n/);
  for (const line of lines) {
    const [suffix, countStr] = line.trim().split(":");
    if (suffix && suffix.toUpperCase() === targetSuffix) {
      const count = Number.parseInt(countStr ?? "0", 10);
      return Number.isFinite(count) ? count : 0;
    }
  }
  return 0;
}

/** Check a single username/email using 5-char SHA-1 k-Anonymity prefix lookup. */
export async function checkUsernameKAnonymity(username: string): Promise<{
  breached: boolean;
  sources: string[];
  prefix: string;
  rangeCount: number;
}> {
  const normalized = username.trim().toLowerCase();
  if (!normalized) {
    return { breached: false, sources: [], prefix: "", rangeCount: 0 };
  }
  const fullHash = await sha1Hex(normalized);
  const prefix = fullHash.slice(0, 5);
  const suffix = fullHash.slice(5);

  const response = await api.queryUsernameBreachRange(prefix);
  const match = response.matches.find((m) => m.suffix.toUpperCase() === suffix);
  return {
    breached: Boolean(match && match.sources.length > 0),
    sources: match?.sources ?? [],
    prefix,
    rangeCount: response.totalChecked,
  };
}

/** Check a single password against the live HIBP Pwned Passwords Range API (k-Anonymity). */
export async function checkPasswordKAnonymity(password: string): Promise<{
  breached: boolean;
  count: number;
  prefix: string;
  status: "checked" | "skipped" | "error";
  source: "HIBP Range API (live k-Anonymity)" | "Offline";
}> {
  if (!password) {
    return {
      breached: false,
      count: 0,
      prefix: "",
      status: "skipped",
      source: "HIBP Range API (live k-Anonymity)",
    };
  }
  const fullHash = await sha1Hex(password);
  const prefix = fullHash.slice(0, 5);

  try {
    const res = await fetch(`${HIBP_PASSWORD_RANGE_URL}${prefix}`, {
      headers: { "Add-Padding": "true" },
    });
    if (!res.ok) {
      throw new Error(`HIBP HTTP ${res.status}`);
    }
    const text = await res.text();
    const count = parseHibpRangeResponse(text, fullHash);
    return {
      breached: count > 0,
      count,
      prefix,
      status: "checked",
      source: "HIBP Range API (live k-Anonymity)",
    };
  } catch {
    return {
      breached: false,
      count: 0,
      prefix,
      status: "error",
      source: "Offline",
    };
  }
}

/** Run k-Anonymity breach checks across all stored vault entries (username + password). */
export async function runVaultBreachReport(
  entries: VaultEntry[],
  options: { checkPasswords?: boolean } = {}
): Promise<BreachCheckResult[]> {
  const checkPasswords = options.checkPasswords !== false;
  const results: BreachCheckResult[] = [];

  for (const entry of entries) {
    const userRes = await checkUsernameKAnonymity(entry.username).catch(() => ({
      breached: false,
      sources: [] as string[],
      prefix: "",
      rangeCount: 0,
    }));

    const passRes = checkPasswords
      ? await checkPasswordKAnonymity(entry.password)
      : {
          breached: false,
          count: 0,
          prefix: "",
          status: "skipped" as const,
          source: "HIBP Range API (live k-Anonymity)" as const,
        };

    results.push({
      entryId: entry.id,
      title: entry.title,
      username: entry.username,
      usernameBreached: userRes.breached,
      usernameBreachSources: userRes.sources,
      usernamePrefix: userRes.prefix,
      usernameRangeCount: userRes.rangeCount,
      passwordBreached: passRes.breached,
      passwordBreachCount: passRes.count,
      passwordPrefix: passRes.prefix,
      passwordStatus: passRes.status,
      passwordSource: passRes.source,
    });
  }

  return results;
}
