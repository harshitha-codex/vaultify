import { describe, expect, it } from "vitest";
import { evaluatePasswordStrength, generatePassword } from "../passwordGenerator";

describe("Phase 3: CSPRNG Password Generator", () => {
  it("generates passwords of the exact requested length with all required character classes", () => {
    const pw = generatePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      excludeAmbiguous: false,
    });
    expect(pw.length).toBe(24);
    expect(/[A-Z]/.test(pw)).toBe(true);
    expect(/[a-z]/.test(pw)).toBe(true);
    expect(/[0-9]/.test(pw)).toBe(true);
    expect(/[^a-zA-Z0-9]/.test(pw)).toBe(true);
  });

  it("excludes ambiguous characters when requested", () => {
    for (let i = 0; i < 20; i++) {
      const pw = generatePassword({
        length: 32,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: false,
        excludeAmbiguous: true,
      });
      expect(/[O0Il1|]/.test(pw)).toBe(false);
    }
  });

  it("throws when no character set is enabled", () => {
    expect(() =>
      generatePassword({
        length: 16,
        uppercase: false,
        lowercase: false,
        numbers: false,
        symbols: false,
        excludeAmbiguous: false,
      })
    ).toThrow(/at least one/i);
  });

  it("scores weak and strong passwords appropriately", () => {
    expect(evaluatePasswordStrength("12345").score).toBe(0);
    expect(evaluatePasswordStrength("Tr0ub4dor&3!xYz9#qLm").score).toBeGreaterThanOrEqual(3);
  });
});
