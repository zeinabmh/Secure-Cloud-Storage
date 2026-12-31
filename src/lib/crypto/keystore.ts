import { importPublicKeyRaw } from "./asymmetric";

const IV_BYTES = 12; // 96-bit IV, the size AES-GCM is designed for

export interface LockContext {
  userId: string;
  type: string; // e.g. "encPrivateKey" or "signPrivateKey"
}

export interface LockedKey {
  iv: Uint8Array<ArrayBuffer>;
  ct: Uint8Array<ArrayBuffer>; // ciphertext with the 16-byte GCM tag appended
}

export interface Session {
  userId: string;
  encPrivateKey: CryptoKey;
  signPrivateKey: CryptoKey;
  encPublicKey: CryptoKey;
  signPublicKey: CryptoKey;
  /**
   * Set if the server's public keys didn't match at login. The public keys here
   * are then recovered from the private keys, and the session is read-only.
   */
  safeMode?: boolean;
}

const utf8 = (s: string) => new TextEncoder().encode(s);

/**
 * Local, self-contained AAD encoding for private-key locking.
 *
 * Binding { userId, type } into the AAD means a locked key can't be silently
 * swapped for a different user's locked key, or for the *other* key type
 * (e.g. swapping a locked signPrivateKey in for where an encPrivateKey is
 * expected) — any such swap changes the AAD, which makes AES-GCM's
 * authentication tag check fail.
 *
 * This is deliberately NOT the shared `lib/crypto/aad.ts` helper — that file
 * is Partner's (used for chunk/filename AAD), so this session doesn't touch
 * it. Keystore's AAD need is small and independent enough to stay local.
 *
 * Encoding as JSON.stringify of a fixed-order array (not an object) avoids
 * any ambiguity from key ordering — `{userId, type}` vs `{type, userId}`
 * could in principle serialize differently across engines, an array can't.
 */
function buildKeystoreAad(context: LockContext): Uint8Array<ArrayBuffer> {
  return utf8(JSON.stringify([context.userId, context.type]));
}

/**
 * Encrypts a private key (exported as pkcs8 bytes) with the user's KEK, so
 * it can be stored on the server without the server ever seeing the key
 * itself. A fresh random IV is generated on every call — AES-GCM security
 * depends on never reusing an IV with the same key.
 */
export async function lockPrivateKey(
  privateKey: CryptoKey,
  kek: CryptoKey,
  context: LockContext,
): Promise<LockedKey> {
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", privateKey);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: buildKeystoreAad(context) },
    kek,
    pkcs8,
  );
  return { iv, ct: new Uint8Array(ct) };
}

/**
 * Decrypts a locked private key and imports it as non-extractable —
 * imported private keys must never be extractable per CLAUDE.md's crypto
 * rules, since the whole point of unlocking is to use the key, not to be
 * able to export it again.
 *
 * Wrong kek, tampered ct, or a mismatched { userId, type } context all fail
 * at the same point: AES-GCM's built-in authentication tag check. That
 * means every failure mode throws the same generic error — there's no way
 * for an attacker to distinguish "wrong password" from "tampered data" by
 * the error alone, which is exactly CLAUDE.md's rule.
 */
export async function unlockPrivateKey(
  locked: LockedKey,
  kek: CryptoKey,
  context: LockContext,
  algorithm: "X25519" | "Ed25519",
  usages: KeyUsage[],
): Promise<CryptoKey> {
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: locked.iv, additionalData: buildKeystoreAad(context) },
    kek,
    locked.ct,
  );
  return crypto.subtle.importKey("pkcs8", pkcs8, algorithm, false, usages);
}

/**
 * Computes the public key that belongs to a locked private key, so the user
 * doesn't have to rely on the one the server sent.
 *
 * Web Crypto can only do this through a JWK export: a private key's JWK also
 * holds its public half, as `x`. That needs an extractable copy of the key,
 * which stays local to this function. The session's keys are never extractable.
 */
export async function recoverPublicKey(
  locked: LockedKey,
  kek: CryptoKey,
  context: LockContext,
  algorithm: "X25519" | "Ed25519",
): Promise<CryptoKey> {
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: locked.iv, additionalData: buildKeystoreAad(context) },
    kek,
    locked.ct,
  );
  try {
    const usages: KeyUsage[] = algorithm === "X25519" ? ["deriveBits"] : ["sign"];
    const key = await crypto.subtle.importKey("pkcs8", pkcs8, algorithm, true, usages);
    const { x } = await crypto.subtle.exportKey("jwk", key);
    if (!x) throw new Error("No public key");
    const base64 = x.replace(/-/g, "+").replace(/_/g, "/");
    return await importPublicKeyRaw(
      Uint8Array.from(atob(base64), (c) => c.charCodeAt(0)),
      algorithm,
    );
  } finally {
    // Best-effort; JS can't guarantee erasure.
    new Uint8Array(pkcs8).fill(0);
  }
}

/**
 * Password change: moves a locked private key from the old KEK to the new one.
 *
 * The session's private keys are non-extractable, so they can't be exported
 * and locked again. Instead this decrypts the stored copy and immediately
 * re-encrypts the same pkcs8 bytes. The bytes are never imported as a key.
 *
 * The AAD stays the same because the key still belongs to the same user and
 * has the same type. The IV is fresh, as for every encryption. A wrong old
 * KEK, tampered data and a wrong context all fail the same GCM tag check.
 */
export async function relockPrivateKey(
  locked: LockedKey,
  oldKek: CryptoKey,
  newKek: CryptoKey,
  context: LockContext,
): Promise<LockedKey> {
  const additionalData = buildKeystoreAad(context);
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: locked.iv, additionalData },
    oldKek,
    locked.ct,
  );
  try {
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, newKek, pkcs8);
    return { iv, ct: new Uint8Array(ct) };
  } finally {
    // Runs even if encryption fails. Best-effort; JS can't guarantee erasure.
    new Uint8Array(pkcs8).fill(0);
  }
}

/**
 * Registration generates private keys as extractable (asymmetric.ts's
 * generateUserKeyPairs), so lockPrivateKey can export them once for storage.
 * After that export, the in-memory session must NOT keep using those
 * extractable originals — it should hold non-extractable keys like every
 * other session key does. This function bridges that gap: it does the same
 * pkcs8 export/import round trip unlockPrivateKey does, just without an
 * encrypt/decrypt step, since there's no stored ciphertext to decrypt yet
 * on the registration path.
 *
 * (On the login path this isn't needed — unlockPrivateKey already produces
 * a non-extractable key directly from the stored locked key.)
 */
export async function reimportAsNonExtractable(
  privateKey: CryptoKey,
  algorithm: "X25519" | "Ed25519",
  usages: KeyUsage[],
): Promise<CryptoKey> {
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", privateKey);
  const nonExtractable = await crypto.subtle.importKey("pkcs8", pkcs8, algorithm, false, usages);
  new Uint8Array(pkcs8).fill(0); // best-effort; JS can't guarantee true erasure
  return nonExtractable;
}

/**
 * Checks that the public keys belong to the private keys. Throws if not.
 *
 * At login the private keys are protected by AES-GCM, but the public keys are
 * just whatever the server sent. Without this check a malicious server could
 * swap in a key of its own, and this browser would ask the CA to certify it.
 */
export async function assertKeyPairsMatch(
  keys: Pick<Session, "encPrivateKey" | "encPublicKey" | "signPrivateKey" | "signPublicKey">,
): Promise<void> {
  // Ed25519: a signature by the private key must verify with the public key.
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const signature = await crypto.subtle.sign("Ed25519", keys.signPrivateKey, challenge);
  const signOk = await crypto.subtle.verify("Ed25519", keys.signPublicKey, signature, challenge);

  // X25519: ECDH with a temporary key pair must give the same secret from
  // both sides, which only works if the user's two halves belong together.
  const temp = (await crypto.subtle.generateKey("X25519", false, ["deriveBits"])) as CryptoKeyPair;
  const viaPrivate = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "X25519", public: temp.publicKey },
      keys.encPrivateKey,
      256,
    ),
  );
  const viaPublic = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "X25519", public: keys.encPublicKey },
      temp.privateKey,
      256,
    ),
  );
  // Both values are local and used once, so a plain comparison is fine here.
  const encOk = viaPrivate.every((byte, i) => byte === viaPublic[i]);

  if (!signOk || !encOk) throw new Error("Key pair mismatch");
}

// In-memory only — this is deliberately a plain module-level variable, not
// anything persisted to localStorage/sessionStorage/cookies. It disappears
// on page reload and on clearSession(), by design.
let currentSession: Session | null = null;
const listeners = new Set<() => void>();

/** Calls `listener` when a session starts or ends. Returns the unsubscribe function. */
export function subscribeToSession(listener: () => void): () => void {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

/** False without a session. */
export function isSafeMode(): boolean {
  return currentSession?.safeMode === true;
}

export function setSession(session: Session): void {
  currentSession = session;
  listeners.forEach((listener) => listener());
}

/** Throws if called before login/registration has set a session. */
export function getSession(): Session {
  if (!currentSession) {
    throw new Error("No active session");
  }
  return currentSession;
}

/** Called on logout — drops the in-memory reference to the unlocked keys. */
export function clearSession(): void {
  currentSession = null;
  listeners.forEach((listener) => listener());
}
