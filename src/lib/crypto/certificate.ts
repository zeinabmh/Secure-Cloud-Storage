import { decodeB64, encodeB64 } from "@/lib/auth/browserBinary";
import { importPublicKeyRaw } from "./asymmetric";

/**
 * Checks certificates from the simulated CA in /ca. A certificate says "the
 * person who reads this mailbox has these keys", signed with the CA's key.
 *
 * SIMULATED: the same team runs the CA, the server and this page, so it isn't
 * independent. See CLAUDE.md for what that means.
 */
export interface Certificate {
  email: string; // trimmed and lowercased
  userId: string;
  encPublicKey: string; // base64 of the raw 32 bytes
  signPublicKey: string;
  issuedAt: number; // milliseconds
  expiresAt: number;
  signature: string; // base64
}

export type CertificateStatus = "valid" | "expired" | "mismatch";

// Next.js replaces NEXT_PUBLIC_ names with their values at build time, so the
// CA's key is part of the page and is never fetched from an API.
export const caUrl = () => process.env.NEXT_PUBLIC_CA_URL ?? "";
const caPublicKey = () => process.env.NEXT_PUBLIC_CA_PUBLIC_KEY ?? "";

/** Without both settings, the app behaves as if certificates didn't exist. */
export function caEnabled(): boolean {
  return caUrl() !== "" && caPublicKey() !== "";
}

/** Must match `certificateBytes` in ca/src/lib/certificate.ts. */
export function certificateBytes(c: Omit<Certificate, "signature">): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(
    JSON.stringify([
      "cert-v1",
      c.email,
      c.userId,
      c.encPublicKey,
      c.signPublicKey,
      c.issuedAt,
      c.expiresAt,
    ]),
  );
}

/**
 * Whether the CA really signed this. Says nothing about whose certificate it
 * is or whether it expired: use `certificateStatus` for that. Never throws, so
 * a malformed certificate counts as having none.
 */
export async function isSignedByCa(certificate: Certificate): Promise<boolean> {
  if (!caEnabled()) return false;
  try {
    const key = await importPublicKeyRaw(decodeB64(caPublicKey()), "Ed25519");
    return await crypto.subtle.verify(
      "Ed25519",
      key,
      decodeB64(certificate.signature),
      certificateBytes(certificate),
    );
  } catch {
    return false;
  }
}

/**
 * Compares a certificate that passed `isSignedByCa` with the contact it came
 * with. `email` must be normalized.
 *
 * "mismatch" wins over "expired": a real certificate for someone else, or for
 * other keys, is a sign of substitution however old it is.
 */
export function certificateStatus(
  certificate: Certificate,
  contact: {
    email: string;
    userId: string;
    encPublicKey: Uint8Array;
    signPublicKey: Uint8Array;
  },
  now: number,
): CertificateStatus {
  if (
    certificate.email !== contact.email ||
    certificate.userId !== contact.userId ||
    certificate.encPublicKey !== encodeB64(contact.encPublicKey) ||
    certificate.signPublicKey !== encodeB64(contact.signPublicKey)
  ) {
    return "mismatch";
  }
  return now < certificate.expiresAt ? "valid" : "expired";
}
