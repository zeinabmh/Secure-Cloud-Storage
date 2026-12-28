const PUBLIC_KEY_BYTES = 32; // raw X25519 and Ed25519 public keys are both 32 bytes
const FINGERPRINT_BYTES = 16;

/**
 * A short, readable identity for a user's public keys, e.g.
 * "3F9A 12C0 7B44 …" (8 groups). Two people compare it outside the app to
 * detect a server that hands out a substituted key.
 *
 * Both keys are covered because swapping either one is an attack: a fake
 * X25519 key exposes files shared with that user, and a fake Ed25519 key
 * makes forged signatures look valid.
 *
 * 16 bytes (128 bits) is enough: an attacker has to find keys matching one
 * specific existing fingerprint (~2^128 work). The 2^64 collision shortcut
 * needs control over both sides, and they don't choose the real user's keys.
 */
export async function fingerprint(
  encPublicKeyRaw: Uint8Array<ArrayBuffer>,
  signPublicKeyRaw: Uint8Array<ArrayBuffer>,
): Promise<string> {
  // Fixed lengths mean the concatenation below can only be split one way.
  if (
    encPublicKeyRaw.length !== PUBLIC_KEY_BYTES ||
    signPublicKeyRaw.length !== PUBLIC_KEY_BYTES
  ) {
    throw new Error("Invalid public key");
  }

  const bothKeys = new Uint8Array(PUBLIC_KEY_BYTES * 2);
  bothKeys.set(encPublicKeyRaw, 0);
  bothKeys.set(signPublicKeyRaw, PUBLIC_KEY_BYTES);

  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bothKeys));
  const hex = Array.from(digest.subarray(0, FINGERPRINT_BYTES), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
  return hex.toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");
}
