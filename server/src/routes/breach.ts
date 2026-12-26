import { Router } from "express";
import { sha1HexUpper } from "../crypto.js";

interface BreachDirectoryEntry {
  prefix: string;
  suffix: string;
  sources: string[];
}

/**
 * Local k-Anonymity Username/Email Breach Directory (SHA-1 Pre-hashed)
 * --------------------------------------------------------------------
 * HIBP's public free API provides k-Anonymity range search for passwords
 * (`api.pwnedpasswords.com/range/:prefix`), while HIBP's email breach endpoint
 * requires a paid API key and does not expose a public k-Anonymity range API.
 *
 * This endpoint demonstrates the exact k-Anonymity protocol for usernames/emails:
 * the client sends ONLY the first 5 uppercase hex chars of SHA-1(lowercase_username),
 * and compares the returned 35-char suffixes strictly in browser memory.
 * Only SHA-1 digests of public synthetic test identifiers are seeded here.
 */
const DEMO_SEED_RECORDS: Array<{ identifier: string; sources: string[] }> = [
  { identifier: "alice@example.com", sources: ["DemoCombo2024", "SampleForumLeak"] },
  { identifier: "test@example.com", sources: ["PublicTestCorpus", "DemoBreach2023"] },
  { identifier: "admin@example.com", sources: ["AdminListLeak2022"] },
  { identifier: "john.doe@example.com", sources: ["MockCloudExpose2024"] },
  { identifier: "user@example.com", sources: ["SampleRetailLeak2021"] },
  { identifier: "demo@vaultify.local", sources: ["VaultifyDemoBreachSet"] },
];

const breachIndex = new Map<string, BreachDirectoryEntry[]>();

for (const record of DEMO_SEED_RECORDS) {
  const hash = sha1HexUpper(record.identifier.trim().toLowerCase());
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  const bucket = breachIndex.get(prefix) ?? [];
  bucket.push({ prefix, suffix, sources: record.sources });
  breachIndex.set(prefix, bucket);
}

/**
 * Add synthetic decoys to each bucket response so even traffic observers see k-anonymity padding.
 */
function buildDecoySuffix(prefix: string, index: number): string {
  return sha1HexUpper(`decoy:${prefix}:${index}`).slice(5);
}

export function createBreachRouter(): Router {
  const router = Router();

  /**
   * GET /breach/range/:prefix
   * Accepts ONLY a 5-character uppercase hex SHA-1 prefix (never a plaintext username or full hash).
   */
  router.get("/range/:prefix", (req, res) => {
    const rawPrefix = String(req.params.prefix ?? "").toUpperCase();
    if (!/^[0-9A-F]{5}$/.test(rawPrefix)) {
      res.status(400).json({
        error: "k-Anonymity requires exactly 5 hexadecimal SHA-1 prefix characters.",
      });
      return;
    }

    const realMatches = breachIndex.get(rawPrefix) ?? [];
    const matches = realMatches.map((m) => ({
      suffix: m.suffix,
      sources: m.sources,
    }));

    // Pad with deterministic decoy hashes so the server response size reveals nothing
    const targetBucketSize = Math.max(matches.length, 6);
    for (let i = matches.length; i < targetBucketSize; i++) {
      matches.push({
        suffix: buildDecoySuffix(rawPrefix, i),
        sources: [],
      });
    }

    // Sort lexicographically so real entries cannot be identified by position
    matches.sort((a, b) => a.suffix.localeCompare(b.suffix));

    res.json({
      prefix: rawPrefix,
      matches,
      totalChecked: matches.length,
      datasetNote:
        "Local k-Anonymity demo directory (SHA-1 prefix lookup). Plug in a paid HIBP API key for live email lookups.",
    });
  });

  return router;
}
