import { describe, expect, it } from "vitest";
import { generateUserKeyPairs } from "../../src/lib/crypto/asymmetric";
import { unwrapFileKey, wrapFileKey, type WrappedFileKey } from "../../src/lib/crypto/wrap";

// A real AES-GCM file key, extractable (as wrapFileKey requires) so it can
// actually be exported and wrapped.
async function makeFileKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt",
  ]) as Promise<CryptoKey>;
}

const context = { fileId: "file-1", version: 1, userId: "owner-1" };

// Proves two CryptoKeys are functionally the same key: encrypt with one,
// decrypt with the other, compare plaintext. Works regardless of whether
// either key is extractable.
async function encryptDecryptRoundTrip(encryptKey: CryptoKey, decryptKey: CryptoKey) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode("file contents");
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, encryptKey, plaintext);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, decryptKey, ct);
  expect(new Uint8Array(decrypted)).toEqual(plaintext);
}

describe("wrap", () => {
  it("wrap then unwrap returns a working file key", async () => {
    const { encKeyPair } = await generateUserKeyPairs();
    const fileKey = await makeFileKey();

    const wrapped = await wrapFileKey(fileKey, encKeyPair.publicKey, context);
    const unwrapped = await unwrapFileKey(
      wrapped,
      encKeyPair.privateKey,
      encKeyPair.publicKey,
      context,
    );

    // Downloads rely on this default; only share.ts opts out.
    expect(unwrapped.extractable).toBe(false);

    // The happy path: the recipient ends up with a key that behaves
    // identically to the original file key.
    await encryptDecryptRoundTrip(fileKey, unwrapped);
  });

  it("fails with the wrong recipient key pair", async () => {
    const { encKeyPair } = await generateUserKeyPairs();
    const otherKeyPair = (await generateUserKeyPairs()).encKeyPair;
    const fileKey = await makeFileKey();

    const wrapped = await wrapFileKey(fileKey, encKeyPair.publicKey, context);

    // Simulates someone who was never granted access trying to unwrap with
    // their own, unrelated key pair.
    await expect(
      unwrapFileKey(wrapped, otherKeyPair.privateKey, otherKeyPair.publicKey, context),
    ).rejects.toThrow();
  });

  it("fails with the correct private key but a mismatched public key", async () => {
    const { encKeyPair } = await generateUserKeyPairs();
    const unrelatedPublicKey = (await generateUserKeyPairs()).encKeyPair.publicKey;
    const fileKey = await makeFileKey();

    const wrapped = await wrapFileKey(fileKey, encKeyPair.publicKey, context);

    // Specifically exercises the myPublicKey parameter added to this
    // session's interface: even with the genuinely correct private key, a
    // wrong myPublicKey reconstructs the wrong HKDF salt, so the derived
    // wrapping key doesn't match and decryption fails.
    await expect(
      unwrapFileKey(wrapped, encKeyPair.privateKey, unrelatedPublicKey, context),
    ).rejects.toThrow();
  });

  it("fails on a tampered wrappedKey", async () => {
    const { encKeyPair } = await generateUserKeyPairs();
    const fileKey = await makeFileKey();
    const wrapped = await wrapFileKey(fileKey, encKeyPair.publicKey, context);

    const tampered: WrappedFileKey = { ...wrapped, wrappedKey: new Uint8Array(wrapped.wrappedKey) };
    tampered.wrappedKey[0] ^= 0xff;

    await expect(
      unwrapFileKey(tampered, encKeyPair.privateKey, encKeyPair.publicKey, context),
    ).rejects.toThrow();
  });

  it("fails on a tampered iv", async () => {
    const { encKeyPair } = await generateUserKeyPairs();
    const fileKey = await makeFileKey();
    const wrapped = await wrapFileKey(fileKey, encKeyPair.publicKey, context);

    const tampered: WrappedFileKey = { ...wrapped, iv: new Uint8Array(wrapped.iv) };
    tampered.iv[0] ^= 0xff;

    await expect(
      unwrapFileKey(tampered, encKeyPair.privateKey, encKeyPair.publicKey, context),
    ).rejects.toThrow();
  });

  it("fails on a tampered ephPub", async () => {
    const { encKeyPair } = await generateUserKeyPairs();
    const fileKey = await makeFileKey();
    const wrapped = await wrapFileKey(fileKey, encKeyPair.publicKey, context);

    // Tampering the ephemeral public key changes both the ECDH shared secret
    // and the HKDF salt on the unwrap side, so this fails for two
    // independent reasons at once.
    const tampered: WrappedFileKey = { ...wrapped, ephPub: new Uint8Array(wrapped.ephPub) };
    tampered.ephPub[0] ^= 0xff;

    await expect(
      unwrapFileKey(tampered, encKeyPair.privateKey, encKeyPair.publicKey, context),
    ).rejects.toThrow();
  });

  it("fails when the context changes", async () => {
    const { encKeyPair } = await generateUserKeyPairs();
    const fileKey = await makeFileKey();
    const wrapped = await wrapFileKey(fileKey, encKeyPair.publicKey, context);

    // Simulates a rollback/reattachment attack: reusing a validly wrapped
    // key but claiming it belongs to a different file version.
    await expect(
      unwrapFileKey(wrapped, encKeyPair.privateKey, encKeyPair.publicKey, {
        ...context,
        version: context.version + 1,
      }),
    ).rejects.toThrow();
  });

  it("uses a unique IV on every wrapFileKey call", async () => {
    const { encKeyPair } = await generateUserKeyPairs();
    const fileKey = await makeFileKey();

    // Guards against an IV-reuse regression under the derived wrapping key.
    const a = await wrapFileKey(fileKey, encKeyPair.publicKey, context);
    const b = await wrapFileKey(fileKey, encKeyPair.publicKey, context);
    expect(a.iv).not.toEqual(b.iv);
  });
});
