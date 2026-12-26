/**
 * Cryptographically Secure Password Generator
 * -------------------------------------------
 * Uses `globalThis.crypto.getRandomValues` with rejection sampling to eliminate
 * modulo bias when selecting characters from the active alphabet.
 */

export interface PasswordGeneratorOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export const DEFAULT_GENERATOR_OPTIONS: PasswordGeneratorOptions = {
  length: 20,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
  excludeAmbiguous: false,
};

const CHARSETS = {
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  numbers: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.?/",
} as const;

const AMBIGUOUS_REGEX = /[O0Il1|]/g;

/** Uniform random integer in [0, max) using rejection sampling (no modulo bias). */
function secureRandomInt(max: number): number {
  if (max <= 0 || max > 0xffffffff) {
    throw new Error("Invalid random range.");
  }
  const limit = Math.floor(0x100000000 / max) * max;
  const buffer = new Uint32Array(1);
  let value: number;
  do {
    globalThis.crypto.getRandomValues(buffer);
    value = buffer[0];
  } while (value >= limit);
  return value % max;
}

/** Fisher-Yates shuffle backed by CSPRNG. */
function secureShuffle(chars: string[]): string[] {
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars;
}

function buildActiveSets(options: PasswordGeneratorOptions): string[] {
  const sets: string[] = [];
  const filter = (set: string) => (options.excludeAmbiguous ? set.replace(AMBIGUOUS_REGEX, "") : set);

  if (options.uppercase) sets.push(filter(CHARSETS.uppercase));
  if (options.lowercase) sets.push(filter(CHARSETS.lowercase));
  if (options.numbers) sets.push(filter(CHARSETS.numbers));
  if (options.symbols) sets.push(filter(CHARSETS.symbols));

  return sets.filter((s) => s.length > 0);
}

/** Generate a cryptographically strong password guaranteeing every selected class appears at least once. */
export function generatePassword(options: PasswordGeneratorOptions = DEFAULT_GENERATOR_OPTIONS): string {
  const length = Math.max(8, Math.min(128, Math.floor(options.length)));
  const activeSets = buildActiveSets(options);
  if (activeSets.length === 0) {
    throw new Error("Select at least one character set to generate a password.");
  }

  const combined = activeSets.join("");
  const chars: string[] = [];

  // Guarantee at least one character from each enabled set
  for (const set of activeSets) {
    if (chars.length < length) {
      chars.push(set[secureRandomInt(set.length)]);
    }
  }

  // Fill the remainder uniformly from the full pool
  while (chars.length < length) {
    chars.push(combined[secureRandomInt(combined.length)]);
  }

  return secureShuffle(chars).join("");
}

export interface PasswordStrength {
  entropyBits: number;
  score: 0 | 1 | 2 | 3 | 4;
  label: "Critical" | "Weak" | "Fair" | "Strong" | "Very Strong";
  color: string;
}

/** Estimate Shannon-style pool entropy and qualitative strength for a password. */
export function evaluatePasswordStrength(password: string): PasswordStrength {
  if (!password) {
    return { entropyBits: 0, score: 0, label: "Critical", color: "#ef4444" };
  }

  let poolSize = 0;
  if (/[a-z]/.test(password)) poolSize += 26;
  if (/[A-Z]/.test(password)) poolSize += 26;
  if (/[0-9]/.test(password)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

  const uniqueRatio = new Set(password).size / password.length;
  const rawEntropy = password.length * Math.log2(Math.max(poolSize, 1));
  const adjusted = Math.round(rawEntropy * Math.max(0.55, uniqueRatio));

  if (adjusted < 36) return { entropyBits: adjusted, score: 0, label: "Critical", color: "#ef4444" };
  if (adjusted < 52) return { entropyBits: adjusted, score: 1, label: "Weak", color: "#f97316" };
  if (adjusted < 72) return { entropyBits: adjusted, score: 2, label: "Fair", color: "#eab308" };
  if (adjusted < 96) return { entropyBits: adjusted, score: 3, label: "Strong", color: "#22c55e" };
  return { entropyBits: adjusted, score: 4, label: "Very Strong", color: "#10b981" };
}
