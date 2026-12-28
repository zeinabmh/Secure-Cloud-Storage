import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { fingerprint } from "../../src/lib/crypto/fingerprint";

const enc = new Uint8Array(32).fill(1);
const sign = new Uint8Array(32).fill(2);

function flipLastBit(key: Uint8Array<ArrayBuffer>) {
  const copy = new Uint8Array(key);
  copy[31] ^= 0x01;
  return copy;
}

describe("fingerprint", () => {
  it("is deterministic", async () => {
    expect(await fingerprint(enc, sign)).toBe(
      await fingerprint(new Uint8Array(enc), new Uint8Array(sign)),
    );
  });

  it("is 8 groups of 4 uppercase hex characters", async () => {
    expect(await fingerprint(enc, sign)).toMatch(/^[0-9A-F]{4}( [0-9A-F]{4}){7}$/);
  });

  it("is the first 16 bytes of SHA-256(enc || sign)", async () => {
    // Computed with Node's separate hash API, so a wrong key order or
    // truncation can't go unnoticed.
    const expected = createHash("sha256").update(enc).update(sign).digest("hex").slice(0, 32);
    expect((await fingerprint(enc, sign)).replaceAll(" ", "")).toBe(expected.toUpperCase());
  });

  it("changes when either key changes, even by one bit", async () => {
    const original = await fingerprint(enc, sign);
    expect(await fingerprint(flipLastBit(enc), sign)).not.toBe(original);
    expect(await fingerprint(enc, flipLastBit(sign))).not.toBe(original);
  });

  it("changes when the two keys are swapped", async () => {
    expect(await fingerprint(sign, enc)).not.toBe(await fingerprint(enc, sign));
  });

  it("rejects keys that aren't 32 bytes", async () => {
    // Same 64 bytes in total, split differently: must not be accepted.
    await expect(fingerprint(new Uint8Array(31), new Uint8Array(33))).rejects.toThrow();
    await expect(fingerprint(enc, new Uint8Array(0))).rejects.toThrow();
  });
});
