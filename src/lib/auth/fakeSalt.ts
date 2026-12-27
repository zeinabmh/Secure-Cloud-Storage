import { createHmac } from "node:crypto";

// Deliberately has no import of ./db (or anything that transitively reaches
// src/lib/db.ts, which throws at module load if MONGODB_URI isn't set) — so
// this stays a pure function, importable and testable with no environment
// or database setup at all. The DB-touching lookup that wraps this lives in
// the /api/auth/salt route handler, the only place that needs it.

const FAKE_SALT_BYTES = 16; // matches the real Argon2 salt length in kdf.ts

/**
 * Deterministic fake salt for an email with no account: HMAC-SHA256(secret,
 * email), truncated to 16 bytes.
 *
 * Why HMAC and not a random value: a *random* fake salt would be a tell in
 * itself, since it would change every time it's requested — a real
 * account's salt never changes. HMAC keyed by a server-only secret gives a
 * fake salt that looks and behaves exactly like a stable, per-account salt,
 * but can't be predicted or reproduced by someone who doesn't know the
 * secret.
 */
export function deriveFakeSalt(email: string, secret: string): Buffer {
  return createHmac("sha256", secret).update(email).digest().subarray(0, FAKE_SALT_BYTES);
}
