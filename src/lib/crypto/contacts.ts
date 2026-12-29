import { fingerprint } from "./fingerprint";
import { getSession } from "./keystore";

/**
 * Remembers each contact's public keys ("pinning"), trusting them on first use
 * as SSH and Signal do.
 *
 * The server supplies everyone's public keys. The first keys seen for a contact
 * are pinned automatically, and different keys are refused from then on. That
 * leaves one gap: a server that lies at the very first contact. Comparing
 * fingerprints outside the app closes it, and upgrades the pin to "verified".
 *
 * Pins live in localStorage. That's fine for secrecy: a fingerprint is a hash of
 * public keys. They are never sent to the server, because the server is exactly
 * who they protect against. The cost is that every browser starts without pins.
 */

export type ContactStatus = "trusted" | "changed";

/** How a pin was made: automatically, or after comparing the fingerprint. */
export type PinKind = "first-use" | "verified";

export interface ContactKeys {
  userId: string;
  encPublicKey: Uint8Array<ArrayBuffer>;
  signPublicKey: Uint8Array<ArrayBuffer>;
  /** The email this contact goes by. Saved with the pin on first use. */
  email?: string;
}

export interface Contact {
  userId: string;
  email: string;
  /** The exact fingerprint that was shown to the user and compared. */
  fingerprint: string;
}

interface Pin {
  email: string | null;
  fingerprint: string;
  kind: PinKind;
}

/** The form emails are pinned and compared in. The server stores them this way too. */
export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

// The signed-in user's ID is part of the slot, so accounts that share a browser
// don't inherit each other's trust.
function slotPrefix(): string {
  return `contact-v1:${getSession().userId}:`;
}

/** Returns null if there is no pin. Throws if storage is unavailable. */
function readPin(key: string): Pin | "damaged" | null {
  const stored = localStorage.getItem(key);
  if (stored === null) return null;
  try {
    const pin = JSON.parse(stored);
    const email = pin?.email ?? null;
    if (typeof pin?.fingerprint !== "string") return "damaged";
    if (email !== null && typeof email !== "string") return "damaged";
    // Pins saved before kinds existed were only made after a comparison. An
    // unknown kind gets the weaker label, so we never claim too much.
    const isVerified = pin.kind === undefined || pin.kind === "verified";
    return {
      email: email === null ? null : normalizeEmail(email),
      fingerprint: pin.fingerprint,
      kind: isVerified ? "verified" : "first-use",
    };
  } catch {
    return "damaged";
  }
}

function writePin(key: string, pin: Pin): void {
  localStorage.setItem(key, JSON.stringify(pin));
}

/** Whether this user already pinned `email` for a contact other than `ownKey`. */
function isEmailPinnedElsewhere(prefix: string, ownKey: string, email: string): boolean {
  for (let i = 0; i < localStorage.length; i++) {
    const key = localStorage.key(i);
    if (!key?.startsWith(prefix) || key === ownKey) continue;
    const pin = readPin(key);
    if (pin && pin !== "damaged" && pin.email === email) return true;
  }
  return false;
}

/**
 * Says whether to trust these keys, and pins them if the contact is new. Pass
 * the same `signPublicKey` bytes that will check the file's signature.
 *
 * - "trusted": first use, or the keys match the pin. (Your own ID is always
 *   trusted and never pinned, because your own files must be checked with your
 *   in-memory key, not the server's.)
 * - "changed": treat the file as Blocked. Either the keys differ from the pin,
 *   the pin is damaged, or a new user ID claims a known contact's email. Without
 *   that last rule, the server could avoid "changed" by inventing a new user.
 *
 * Keys never change in this app (a password change keeps them), so there is
 * deliberately no way to accept new ones.
 *
 * For a contact with a pinned email, a different `email` is ignored here: show
 * `pinnedEmail` instead.
 *
 * Throws if a key isn't 32 bytes, or if the pin can't be read or saved: trusting
 * keys we can't remember would mean never noticing a change.
 */
export async function contactStatus({
  userId,
  encPublicKey,
  signPublicKey,
  email,
}: ContactKeys): Promise<ContactStatus> {
  if (userId === getSession().userId) return "trusted";
  // Chosen before the await, so a change of account can't redirect the pin.
  const prefix = slotPrefix();
  const key = prefix + userId;
  const current = await fingerprint(encPublicKey, signPublicKey);

  // No awaits from here on, so parallel calls can't both see "no pin".
  const pin = readPin(key);
  if (pin === "damaged") return "changed";
  if (pin && pin.fingerprint !== current) return "changed";

  const newEmail = email && !pin?.email ? normalizeEmail(email) : null;
  if (newEmail && isEmailPinnedElsewhere(prefix, key, newEmail)) return "changed";
  if (!pin || newEmail) {
    writePin(key, {
      email: newEmail,
      fingerprint: current,
      kind: pin?.kind ?? "first-use",
    });
  }
  return "trusted";
}

/**
 * Marks a contact as verified. Call it only after the user confirmed that the
 * fingerprints match.
 *
 * Throws instead of replacing a different fingerprint or a damaged pin. Also
 * throws if the browser can't save it.
 */
export function pinContact({ userId, email, fingerprint }: Contact): void {
  const key = slotPrefix() + userId;
  const existing = readPin(key);
  if (existing === "damaged" || (existing && existing.fingerprint !== fingerprint)) {
    throw new Error("Contact key changed");
  }
  writePin(key, { email: normalizeEmail(email), fingerprint, kind: "verified" });
}

// For display only, where unavailable storage or a damaged pin shows as "no pin".
function findPin(userId: string): Pin | null {
  const key = slotPrefix() + userId;
  try {
    const pin = readPin(key);
    return pin === "damaged" ? null : pin;
  } catch {
    return null;
  }
}

/** How this contact was pinned, or null if not pinned. For labels only. */
export function pinKind(userId: string): PinKind | null {
  return findPin(userId)?.kind ?? null;
}

/**
 * The email saved with the pin, or null. Show this instead of the server's
 * email, which could name a different contact.
 */
export function pinnedEmail(userId: string): string | null {
  return findPin(userId)?.email ?? null;
}
