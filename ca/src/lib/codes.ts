import { createHmac, randomInt, timingSafeEqual } from "node:crypto";

export const CODE_DIGITS = 8;
export const CODE_LIFETIME_MS = 10 * 60 * 1000;
/** With 8 digits, five guesses succeed about once in 20 million tries. */
export const MAX_ATTEMPTS = 5;

export function generateCode(): string {
  return randomInt(10 ** CODE_DIGITS).toString().padStart(CODE_DIGITS, "0");
}

/**
 * Only this HMAC is stored. A plain hash wouldn't help: with 8 digits, anyone
 * who reads the database could try every code. They would also need the secret.
 */
export function hashCode(requestId: string, code: string, secret: string): Buffer {
  return createHmac("sha256", secret).update(`${requestId}:${code}`).digest();
}

/** Constant time: how long it takes doesn't reveal how much of the code was right. */
export function codeMatches(stored: Buffer, requestId: string, code: string, secret: string) {
  const computed = hashCode(requestId, code, secret);
  return stored.length === computed.length && timingSafeEqual(stored, computed);
}
