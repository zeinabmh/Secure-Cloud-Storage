import { argon2id } from "hash-wasm";

// Argon2id cost parameters (CLAUDE.md: 64 MiB, 3 passes, parallelism 1).
// Memory is specified in KiB by hash-wasm, so 65536 KiB = 64 MiB.
const ARGON2_MEMORY_KIB = 65536; // 64 MiB
const ARGON2_ITERATIONS = 3;
const ARGON2_PARALLELISM = 1;
const ARGON2_HASH_LENGTH = 32; // 32 bytes = 256 bits of root key material
const SALT_BYTES = 16; // 128-bit salt, enough to make rainbow tables useless

// Small helper so the HKDF "info" strings below are UTF-8 bytes, not JS strings
// (Web Crypto only accepts BufferSource for `info`).
const utf8 = (s: string) => new TextEncoder().encode(s);

/**
 * A fresh random salt for a new user's Argon2id hashing. Must be stored
 * alongside the user's account (it's not secret) so login can re-derive the
 * same keys from the same password.
 */
export function generateSalt(): Uint8Array<ArrayBuffer> {
  // crypto.getRandomValues is the CSPRNG — never Math.random() for anything
  // security-relevant.
  return crypto.getRandomValues(new Uint8Array(SALT_BYTES));
}

export interface DerivedKeys {
  authKey: Uint8Array<ArrayBuffer>;
  kek: CryptoKey;
}

/**
 * Password -> Argon2id -> HKDF-SHA-256 -> { authKey, kek }.
 *
 * Why two keys from one password: we never want the value that unlocks the
 * user's private keys (kek) to also be the value the server sees at login
 * (authKey) — if the server were ever compromised, an attacker who reads the
 * stored authKey hash should not gain anything that helps decrypt files.
 * HKDF with two different `info` strings gives us two independent keys from
 * a single expensive Argon2id computation, so we don't need to run Argon2id
 * twice.
 *
 * HKDF salt choice: both derivations below reuse the same Argon2 salt passed
 * in, instead of a second, HKDF-specific salt. This is safe because the
 * salt's only job here is domain separation, and the distinct `info` strings
 * ("auth-v1" vs "kek-v1") already guarantee `authKey` and `kek` can never
 * collide — the salt doesn't need to do that job too.
 */
export async function deriveKeys(
  password: string,
  salt: Uint8Array<ArrayBuffer>,
): Promise<DerivedKeys> {
  // Step 1: slow, memory-hard hash of the password. This is what makes
  // offline password guessing expensive even if the attacker has the salt.
  const rootKey = await argon2id({
    password,
    salt,
    iterations: ARGON2_ITERATIONS,
    parallelism: ARGON2_PARALLELISM,
    memorySize: ARGON2_MEMORY_KIB,
    hashLength: ARGON2_HASH_LENGTH,
    outputType: "binary",
  });

  // Step 2: import the Argon2id output as HKDF input key material. This key
  // is not extractable usage-wise (importKey usages below are deriveBits /
  // deriveKey only) — it can only be used to derive the two keys we want,
  // not exported or used for anything else.
  //
  // hash-wasm's return type isn't pinned to a concrete ArrayBuffer backing,
  // so wrap it in a fresh Uint8Array before handing it to Web Crypto.
  const hkdfKey = await crypto.subtle.importKey("raw", new Uint8Array(rootKey), "HKDF", false, [
    "deriveBits",
    "deriveKey",
  ]);

  // Step 3a: derive authKey as raw bytes (HKDF "deriveBits", not "deriveKey")
  // because this value has to leave the browser — it's what gets sent to the
  // server at login. The server (never the browser) computes
  // SHA-256(authKey) and compares it to the stored hash; authKey itself is
  // never hashed client-side, logged, or persisted anywhere on this side.
  const authKeyBits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8("auth-v1") },
    hkdfKey,
    256,
  );

  // Step 3b: derive kek directly as a CryptoKey ("deriveKey", not
  // "deriveBits") with extractable: false. This means the raw key material
  // never exists as a plain byte array we could accidentally log or leak —
  // only the opaque CryptoKey handle exists, and it can only be used to
  // encrypt/decrypt, never exported.
  const kek = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8("kek-v1") },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );

  // Best-effort zeroing of the intermediate Argon2id output now that both
  // keys have been derived from it. JavaScript can't guarantee true secure
  // erasure (the garbage collector may have already copied these bytes
  // elsewhere), but overwriting is still better than leaving it untouched.
  rootKey.fill(0);

  return { authKey: new Uint8Array(authKeyBits), kek };
}
