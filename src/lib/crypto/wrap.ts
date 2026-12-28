import { exportPublicKeyRaw } from "./asymmetric";

const IV_BYTES = 12; // 96-bit IV, the size AES-GCM is designed for

export interface WrapContext {
  fileId: string;
  version: number;
  userId: string;
}

export interface WrappedFileKey {
  wrappedKey: Uint8Array<ArrayBuffer>;
  iv: Uint8Array<ArrayBuffer>;
  ephPub: Uint8Array<ArrayBuffer>;
}

const utf8 = (s: string) => new TextEncoder().encode(s);

/**
 * Local, self-contained AAD encoding for the wrapped file key, binding
 * { fileId, version, userId } into the ciphertext so a wrapped key can't be
 * silently reattached to a different file, a different version of the same
 * file (rollback), or a different recipient.
 *
 * Distinct from the shared `lib/crypto/aad.ts` (Partner's file, used for
 * chunk/filename AAD) and from keystore's own AAD helper — same
 * JSON-array-of-fixed-order convention for the same reason (no ambiguity
 * from object key ordering), but a different shape, so it stays local here.
 */
function buildWrapAad(context: WrapContext): Uint8Array<ArrayBuffer> {
  return utf8(JSON.stringify([context.fileId, context.version, context.userId]));
}

/** Simple byte concatenation, used to build the HKDF salt below. */
function concatBytes(
  a: Uint8Array<ArrayBuffer>,
  b: Uint8Array<ArrayBuffer>,
): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/**
 * Turns an ECDH shared secret into an AES-GCM key via HKDF. Both wrap and
 * unwrap call this with the same shared secret (ECDH is symmetric: either
 * side can compute the same value from their own private key + the other
 * side's public key) and the same salt, so they end up with the same
 * wrapping key without ever transmitting it.
 */
async function deriveWrappingKey(
  sharedSecretBits: ArrayBuffer,
  salt: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  const hkdfKey = await crypto.subtle.importKey("raw", sharedSecretBits, "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8("file-key-wrap-v1") },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Wraps a 256-bit AES-GCM file key for one recipient — this is the "ECIES"
 * part of the design: Elliptic-Curve Integrated Encryption Scheme.
 *
 * `fileKey` must have been generated with `extractable: true` — wrapping
 * needs to export its raw bytes in order to encrypt them for the recipient.
 *
 * Why an ephemeral key pair: generating a brand-new X25519 key pair for
 * every single wrap call (instead of reusing the file owner's own key pair)
 * means the ECDH shared secret — and therefore the derived wrapping key —
 * is different every time, even when wrapping the exact same file key for
 * the exact same recipient twice. That's what makes the fresh IV meaningful:
 * without a fresh shared secret per call, two wraps of the same file key
 * would risk IV reuse under what is effectively the same AES-GCM key.
 */
export async function wrapFileKey(
  fileKey: CryptoKey,
  recipientPublicKey: CryptoKey,
  context: WrapContext,
): Promise<WrappedFileKey> {
  // A one-time-use key pair: its private half is discarded after this call
  // (never stored, never returned) — only the public half (ephPub) needs to
  // travel with the wrapped key so the recipient can redo the ECDH.
  const ephemeralKeyPair = (await crypto.subtle.generateKey("X25519", true, [
    "deriveBits",
  ])) as CryptoKeyPair;

  // ECDH: combines our ephemeral private key with the recipient's public
  // key into a shared secret only someone holding the recipient's matching
  // private key could also compute.
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: "X25519", public: recipientPublicKey },
    ephemeralKeyPair.privateKey,
    256,
  );

  const ephPub = await exportPublicKeyRaw(ephemeralKeyPair.publicKey);
  const recipientPub = await exportPublicKeyRaw(recipientPublicKey);
  // Salt = ephemeral public key + recipient public key. Binding both public
  // keys into the salt ties the derived wrapping key to this specific
  // (ephemeral, recipient) pairing, on top of what the ECDH secret already
  // provides.
  const salt = concatBytes(ephPub, recipientPub);

  const wrappingKey = await deriveWrappingKey(sharedSecret, salt);

  const fileKeyRaw = await crypto.subtle.exportKey("raw", fileKey);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const wrappedKey = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: buildWrapAad(context) },
    wrappingKey,
    fileKeyRaw,
  );

  return { wrappedKey: new Uint8Array(wrappedKey), iv, ephPub };
}

/**
 * Unwraps a file key with the current user's key pair.
 *
 * `myPublicKey` is required in addition to `myPrivateKey` — this is a
 * deliberate addition to CLAUDE.md's originally pinned signature. Web
 * Crypto has no operation that recovers a public key from a private X25519
 * `CryptoKey`, so without `myPublicKey` passed in explicitly, there would be
 * no way to reconstruct the `ephPub + recipientPublicKey` salt the wrap side
 * used — the HKDF-derived wrapping key would come out different, and
 * decryption would fail even with the genuinely correct private key.
 *
 * Throws on any failure: wrong key pair, tampered wrappedKey/iv/ephPub, a
 * mismatched myPublicKey, or a changed context (fileId/version/userId) all
 * fail at the AES-GCM authentication tag check, the same way every other
 * tamper-detection in this codebase does.
 *
 * The result is non-extractable unless `extractable: true` is passed. Only
 * share.ts should do that: wrapping the key for another user needs its raw
 * bytes. Downloads must keep the default.
 */
export async function unwrapFileKey(
  wrapped: WrappedFileKey,
  myPrivateKey: CryptoKey,
  myPublicKey: CryptoKey,
  context: WrapContext,
  { extractable = false }: { extractable?: boolean } = {},
): Promise<CryptoKey> {
  const ephemeralPublicKey = await crypto.subtle.importKey(
    "raw",
    wrapped.ephPub,
    "X25519",
    true,
    [],
  );

  // Same ECDH computation as the wrap side, just from the other direction:
  // our private key + their (ephemeral) public key. X25519 ECDH is
  // symmetric, so this yields the identical shared secret wrapFileKey
  // computed.
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: "X25519", public: ephemeralPublicKey },
    myPrivateKey,
    256,
  );

  const myPub = await exportPublicKeyRaw(myPublicKey);
  // Must match the wrap side's salt order exactly (ephPub first, then the
  // recipient's own public key) or the derived wrapping key won't match.
  const salt = concatBytes(wrapped.ephPub, myPub);

  const wrappingKey = await deriveWrappingKey(sharedSecret, salt);

  const fileKeyRaw = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: wrapped.iv, additionalData: buildWrapAad(context) },
    wrappingKey,
    wrapped.wrappedKey,
  );

  // Non-extractable by default: once unwrapped, the file key can be used to
  // decrypt the file's chunks, but never re-exported as raw bytes.
  return crypto.subtle.importKey("raw", fileKeyRaw, "AES-GCM", extractable, [
    "encrypt",
    "decrypt",
  ]);
}
