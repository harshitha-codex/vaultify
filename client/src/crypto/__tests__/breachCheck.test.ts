import { describe, expect, it } from "vitest";
import { parseHibpRangeResponse } from "../breachCheck";
import { sha1Hex } from "../vaultCrypto";

describe("Phase 4: k-Anonymity Breach Checker", () => {
  it("matches exact SHA-1 suffix locally from HIBP range response", async () => {
    const hash = await sha1Hex("password");
    const suffix = hash.slice(5);
    const mockBody = [
      "0018A45C4D1DEF81644B54AB7F969B88D65:12",
      `${suffix}:9545824`,
      "003D68EB55068C33ACE09247EE4C639306B:3",
    ].join("\r\n");

    expect(parseHibpRangeResponse(mockBody, hash)).toBe(9545824);
  });

  it("returns 0 when suffix is not present in the range response", async () => {
    const hash = await sha1Hex("Un1qu3!Vaultify#Pass$2026");
    const mockBody = [
      "0018A45C4D1DEF81644B54AB7F969B88D65:12",
      "003D68EB55068C33ACE09247EE4C639306B:3",
    ].join("\n");

    expect(parseHibpRangeResponse(mockBody, hash)).toBe(0);
  });
});
