import { describe, expect, it } from "vitest";
import { deriveKeys, generateSalt } from "../../src/lib/crypto/kdf";

// kek is non-extractable, so we can't compare two keks byte-for-byte. Instead
// we prove "same kek" by encrypting with one and decrypting with the other.
async function kekRoundTrip(kek: CryptoKey, plaintext: Uint8Array<ArrayBuffer>) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, kek, plaintext);
  return { iv, ct: new Uint8Array(ct) };
}

describe("kdf", () => {
  it("same password + salt derive the same authKey and an interoperable kek", async () => {
    const salt = generateSalt();
    const a = await deriveKeys("correct horse battery staple", salt);
    const b = await deriveKeys("correct horse battery staple", salt);

    // authKey is raw bytes, so a direct equality check works.
    expect(new Uint8Array(a.authKey)).toEqual(new Uint8Array(b.authKey));

    // kek is an opaque CryptoKey, so "same key" is proven by using one to
    // encrypt and the other to decrypt successfully.
    const plaintext = new TextEncoder().encode("hello");
    const { iv, ct } = await kekRoundTrip(a.kek, plaintext);
    const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, b.kek, ct);
    expect(new Uint8Array(decrypted)).toEqual(plaintext);
  });

  it("a different salt produces a different authKey", async () => {
    const saltA = generateSalt();
    const saltB = generateSalt();
    const a = await deriveKeys("same password", saltA);
    const b = await deriveKeys("same password", saltB);
    expect(new Uint8Array(a.authKey)).not.toEqual(new Uint8Array(b.authKey));
  });

  it("a different password produces a different authKey", async () => {
    const salt = generateSalt();
    const a = await deriveKeys("password one", salt);
    const b = await deriveKeys("password two", salt);
    expect(new Uint8Array(a.authKey)).not.toEqual(new Uint8Array(b.authKey));
  });

  it("kek is a non-extractable CryptoKey", async () => {
    const salt = generateSalt();
    const { kek } = await deriveKeys("whatever", salt);
    // Guards against a regression that accidentally derives kek with
    // extractable: true, which would violate CLAUDE.md's crypto rules.
    expect(kek.extractable).toBe(false);
    expect(kek.type).toBe("secret");
  });
});
