import {
  caEnabled,
  certificateStatus,
  isSignedByCa,
  type Certificate,
} from "./certificate";
import { fingerprint } from "./fingerprint";
import { getSession } from "./keystore";

/**
 * Remembers each contact's public keys ("pinning"), trusting them on first use
 * as SSH and Signal do.
 *
 * The server supplies everyone's public keys. The first keys seen for a contact
 * are pinned automatically, and different keys are refused from then on. That
 * leaves one gap: a server that lies at the very first contact.
 *
 * The simulated CA closes it. If it is on, trust on first use is replaced: only
 * contacts with a valid certificate are accepted, and nothing else can accept them.
 *
 * Pins live in localStorage. That's fine for secrecy: a fingerprint is a hash of
 * public keys. They are never sent to the server, because the server is exactly
 * who they protect against. The cost is that every browser starts without pins.
 */

export type ContactStatus = "trusted" | "changed" | "uncertified";

/** How a pin was made: automatically, or with a valid CA certificate. */
export type PinKind = "first-use" | "certified";

export interface ContactKeys {
  userId: string;
  encPublicKey: Uint8Array<ArrayBuffer>;
  signPublicKey: Uint8Array<ArrayBuffer>;
  /** The email this contact goes by. Saved with the pin on first use. */
  email?: string;
  /** The certificate the server sent with these keys, if any. */
  certificate?: Certificate | null;
}

/** Shown wherever a contact is refused for having no valid certificate. */
export const NOT_CERTIFIED = "This user is not certified";

interface Pin {
  email: string | null;
  fingerprint: string;
  /** "certified" once a valid certificate was seen, and never set back. */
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
    // Older versions also had "verified" (a person compared the fingerprint) and
    // kept `wasCertified` separately. A comparison no longer counts for anything.
    const isCertified = pin.kind === "certified" || pin.wasCertified === true;
    return {
      email: email === null ? null : normalizeEmail(email),
      fingerprint: pin.fingerprint,
      kind: isCertified ? "certified" : "first-use",
    };
  } catch {
    return "damaged";
  }
}

function writePin(key: string, pin: Pin): void {
  localStorage.setItem(key, JSON.stringify(pin));
}

/** Whether this user already pinned `email` for a contact other than `ownKey`. */
function isEmailPinnedElsewhere(
  prefix: string,
  ownKey: string,
  email: string,
): boolean {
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
 * - "trusted": first use (CA off only), or the keys match the pin. With the CA
 *   on, the contact also needs a valid certificate every time. (Your own ID is
 *   always trusted and never pinned, because your own files must be checked with
 *   your in-memory key, not the server's.)
 * - "changed": treat the file as Blocked. Either the keys differ from the pin,
 *   the pin is damaged, or a new user ID claims a known contact's email. Without
 *   that last rule, the server could avoid "changed" by inventing a new user.
 *   With the CA on, also a certificate the CA signed for another email, user or
 *   key. It is refused even on first use, and nothing is pinned. A certificate
 *   that is missing or forged is also "changed" if a valid one was seen before.
 * - "uncertified" (CA on only): no valid certificate. Don't share with them or
 *   open their files. Nothing is pinned. Only a valid certificate changes this:
 *   a pin made on first use while the CA was off doesn't count.
 *
 * An expired certificate that the CA really signed for these keys is normal, so
 * it is "uncertified" and never "changed". A certificate never overrides a pin.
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
  certificate,
}: ContactKeys): Promise<ContactStatus> {
  if (userId === getSession().userId) return "trusted";
  // Chosen before the await, so a change of account can't redirect the pin.
  const prefix = slotPrefix();
  const key = prefix + userId;
  const current = await fingerprint(encPublicKey, signPublicKey);
  const signed =
    certificate && (await isSignedByCa(certificate)) ? certificate : null;

  // No awaits from here on, so parallel calls can't both see "no pin".
  const pin = readPin(key);
  if (pin === "damaged") return "changed";
  if (pin && pin.fingerprint !== current) return "changed";

  const newEmail = email && !pin?.email ? normalizeEmail(email) : null;
  if (newEmail && isEmailPinnedElsewhere(prefix, key, newEmail))
    return "changed";

  // The pinned email wins over the server's. Without either, the other fields
  // are still compared, but nobody is certified under an email we didn't expect.
  const knownEmail = pin?.email ?? newEmail;
  const certified =
    signed &&
    certificateStatus(
      signed,
      {
        userId,
        encPublicKey,
        signPublicKey,
        email: knownEmail ?? signed.email,
      },
      Date.now(),
    );
  if (certified === "mismatch") return "changed";

  const isCertified = certified === "valid" && knownEmail !== null;
  if (caEnabled()) {
    // Certificates don't disappear by themselves, so the server is hiding it.
    if (!signed && pin?.kind === "certified") return "changed";
    if (!isCertified) return "uncertified";
  }

  const kind = isCertified ? "certified" : (pin?.kind ?? "first-use");
  if (!pin || newEmail || kind !== pin.kind) {
    writePin(key, { email: knownEmail, fingerprint: current, kind });
  }
  return "trusted";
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
  const kind = findPin(userId)?.kind ?? null;
  // With the CA off, its certificates count for nothing.
  return kind === "certified" && !caEnabled() ? "first-use" : kind;
}

/** The label shown next to a contact. */
export function contactLabel(kind: PinKind): string {
  return kind === "certified" ? "Verified" : "Known contact";
}

/**
 * The email saved with the pin, or null. Show this instead of the server's
 * email, which could name a different contact.
 */
export function pinnedEmail(userId: string): string | null {
  return findPin(userId)?.email ?? null;
}
