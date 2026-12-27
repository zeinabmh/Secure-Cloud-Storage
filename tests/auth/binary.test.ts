import { Binary } from "mongodb";
import { describe, expect, it } from "vitest";
import {
  b64ToBuffer,
  bufferToB64,
  decodeB64Field,
  isNonEmptyString,
  isValidUuid,
  toBuffer,
} from "../../src/lib/auth/binary";

describe("bufferToB64 / b64ToBuffer", () => {
  it("round-trips arbitrary bytes", () => {
    const original = new Uint8Array([0, 1, 2, 250, 255, 128, 42]);
    const roundTripped = b64ToBuffer(bufferToB64(original));
    expect(new Uint8Array(roundTripped)).toEqual(original);
  });
});

describe("isValidUuid", () => {
  it("accepts a real crypto.randomUUID() output", () => {
    expect(isValidUuid(crypto.randomUUID())).toBe(true);
  });

  it("rejects obvious garbage", () => {
    expect(isValidUuid("not-a-uuid")).toBe(false);
    expect(isValidUuid("")).toBe(false);
    expect(isValidUuid(123)).toBe(false);
    expect(isValidUuid(undefined)).toBe(false);
  });

  it("rejects a UUID with the wrong version nibble", () => {
    // Same shape as a real UUID, but the version nibble is "1", not "4".
    expect(isValidUuid("123e4567-e89b-12d3-a456-426614174000")).toBe(false);
  });
});

describe("isNonEmptyString", () => {
  it("accepts non-empty strings only", () => {
    expect(isNonEmptyString("a")).toBe(true);
    expect(isNonEmptyString("")).toBe(false);
    expect(isNonEmptyString(null)).toBe(false);
    expect(isNonEmptyString(42)).toBe(false);
  });
});

describe("decodeB64Field", () => {
  it("decodes a valid base64 string within bounds", () => {
    const bytes = new Uint8Array(16).fill(7);
    const encoded = bufferToB64(bytes);
    const decoded = decodeB64Field(encoded, { exactBytes: 16 });
    expect(decoded).not.toBeNull();
    expect(new Uint8Array(decoded!)).toEqual(bytes);
  });

  it("rejects the wrong exact length", () => {
    const encoded = bufferToB64(new Uint8Array(16));
    expect(decodeB64Field(encoded, { exactBytes: 32 })).toBeNull();
  });

  it("rejects data over the max length", () => {
    const encoded = bufferToB64(new Uint8Array(100));
    expect(decodeB64Field(encoded, { maxBytes: 50 })).toBeNull();
  });

  it("rejects non-string input", () => {
    expect(decodeB64Field(undefined)).toBeNull();
    expect(decodeB64Field(123)).toBeNull();
    expect(decodeB64Field("")).toBeNull();
  });
});

describe("toBuffer", () => {
  it("returns a Buffer unchanged", () => {
    const buf = Buffer.from([1, 2, 3]);
    expect(toBuffer(buf)).toBe(buf);
  });

  it("unwraps a Mongo Binary back to the original bytes", () => {
    const original = Buffer.from([9, 8, 7, 6]);
    const binary = new Binary(original);
    expect(toBuffer(binary)).toEqual(original);
  });
});
