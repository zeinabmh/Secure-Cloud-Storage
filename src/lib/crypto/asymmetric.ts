export interface UserKeyPairs {
  encKeyPair: CryptoKeyPair; // X25519 — used for ECDH in wrap.ts's file-key wrapping
  signKeyPair: CryptoKeyPair; // Ed25519 — used to sign uploaded file metadata
}

/**
 * Generates both key pairs for a new user: one for key agreement (X25519,
 * so other users can wrap a file key for this user without ever learning
 * this user's private key) and one for signing (Ed25519, so this user's
 * uploads can be verified as authentic and un-tampered).
 *
 * Both private keys are generated `extractable: true` — but only
 * temporarily. Right after this call, the caller exports them once to lock
 * them with the KEK for storage (see keystore.ts's `lockPrivateKey`), and
 * then re-imports non-extractable copies for actual use in the session
 * (`reimportAsNonExtractable`). CLAUDE.md's rule that private keys must be
 * non-extractable applies to how they're *used* day to day, not to this
 * one-time generation/locking step, which structurally requires exporting
 * them once.
 */
export async function generateUserKeyPairs(): Promise<UserKeyPairs> {
  const encKeyPair = (await crypto.subtle.generateKey("X25519", true, [
    "deriveBits",
  ])) as CryptoKeyPair;

  const signKeyPair = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;

  return { encKeyPair, signKeyPair };
}

/**
 * Exports a public key as raw bytes, e.g. to send to the server or to
 * another user for sharing. Public keys are never secret, so this is safe
 * regardless of whether the key was generated extractable or not (public
 * keys are always importable with extractable: true).
 */
export async function exportPublicKeyRaw(key: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  const raw = await crypto.subtle.exportKey("raw", key);
  return new Uint8Array(raw);
}

/**
 * Re-imports a public key from raw bytes (e.g. a recipient's public key
 * fetched from the server before sharing a file with them). `usages` differ
 * by algorithm: an X25519 public key has no operations of its own (it's only
 * ever the `public` parameter of someone else's deriveBits call), while an
 * Ed25519 public key is used to verify signatures.
 */
export async function importPublicKeyRaw(
  bytes: Uint8Array<ArrayBuffer>,
  algorithm: "X25519" | "Ed25519",
): Promise<CryptoKey> {
  const usages: KeyUsage[] = algorithm === "X25519" ? [] : ["verify"];
  return crypto.subtle.importKey("raw", bytes, algorithm, true, usages);
}
