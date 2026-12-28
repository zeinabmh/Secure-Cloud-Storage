import { fingerprint } from "./fingerprint";
import { getSession } from "./keystore";

/**
 * Remembers contacts whose fingerprint the user has compared ("pinning").
 *
 * The server supplies everyone's public keys, so a signature only proves who
 * signed a file if the signing key was checked outside the app. Without pins, a
 * malicious server could sign a file with its own key and show it as Alice's.
 *
 * Pins live in localStorage. That's fine for secrecy: a fingerprint is a hash of
 * public keys. They are never sent to the server, because the server is exactly
 * who they protect against. The cost is that every browser starts without pins.
 */

export type ContactStatus = "trusted" | "unverified" | "changed";

export interface ContactKeys {
  userId: string;
  encPublicKey: Uint8Array<ArrayBuffer>;
  signPublicKey: Uint8Array<ArrayBuffer>;
}

export interface Contact {
  userId: string;
  email: string;
  /** The exact fingerprint that was shown to the user and compared. */
  fingerprint: string;
}

// The signed-in user's ID is part of the slot, so accounts that share a browser
// don't inherit each other's trust.
function slot(contactUserId: string): string {
  return `contact-v1:${getSession().userId}:${contactUserId}`;
}

/** Returns null for a missing or damaged pin. Throws if storage is unavailable. */
function readPin(key: string): { email: string; fingerprint: string } | null {
  const stored = localStorage.getItem(key);
  if (stored === null) return null;
  try {
    const pin = JSON.parse(stored);
    if (typeof pin?.email !== "string" || typeof pin?.fingerprint !== "string") return null;
    return { email: pin.email, fingerprint: pin.fingerprint };
  } catch {
    return null;
  }
}

// For lookups, unavailable storage counts as "no pin". Losing a pin must only
// ever cost another comparison, never grant trust.
function findPin(userId: string) {
  const key = slot(userId);
  try {
    return readPin(key);
  } catch {
    return null;
  }
}

/**
 * Says whether these keys belong to a contact the user has verified. Pass the
 * same `signPublicKey` bytes that will check the file's signature.
 *
 * - "trusted": the keys match the pin. (Your own ID is always trusted, because
 *   your own files must be checked with your in-memory key, not the server's.)
 * - "unverified": never compared in this browser. The signature proves nothing yet.
 * - "changed": the keys differ from the pin. Treat the file as Blocked.
 *
 * Throws if a key isn't 32 bytes.
 */
export async function contactStatus({
  userId,
  encPublicKey,
  signPublicKey,
}: ContactKeys): Promise<ContactStatus> {
  if (userId === getSession().userId) return "trusted";
  const pin = findPin(userId);
  const current = await fingerprint(encPublicKey, signPublicKey);
  if (!pin) return "unverified";
  return pin.fingerprint === current ? "trusted" : "changed";
}

/**
 * Remembers a contact. Call it only after the user confirmed the comparison.
 *
 * Throws instead of replacing a different fingerprint. A user's keys never
 * change in this app (a password change keeps them), so a different one is
 * always suspicious. Also throws if the browser can't save it.
 */
export function pinContact({ userId, email, fingerprint }: Contact): void {
  const key = slot(userId);
  const existing = readPin(key);
  if (existing && existing.fingerprint !== fingerprint) throw new Error("Contact key changed");
  localStorage.setItem(
    key,
    JSON.stringify({ email: email.trim().toLowerCase(), fingerprint }),
  );
}

/**
 * The email the user compared the fingerprint for, or null if not pinned. Show
 * this instead of the server's email, which could name a different contact.
 */
export function pinnedEmail(userId: string): string | null {
  return findPin(userId)?.email ?? null;
}
