import { createPrivateKey, sign } from "node:crypto";

// No imports from the rest of the app, so the main app's tests can check that
// both sides agree on the format.

/** 1 year. There is no revocation, so this limits how long a mistake lasts. */
export const CERTIFICATE_LIFETIME_MS = 365 * 24 * 60 * 60 * 1000;

/** What the certificate vouches for. Keys are base64 of the raw 32 bytes. */
export interface Subject {
  email: string; // trimmed and lowercased
  userId: string;
  encPublicKey: string;
  signPublicKey: string;
}

export interface Certificate extends Subject {
  issuedAt: number; // milliseconds
  expiresAt: number;
  signature: string; // base64
}

/**
 * The exact bytes that get signed. Must match `certificateBytes` in the main
 * app's src/lib/crypto/certificate.ts. An array has a fixed order, and
 * "cert-v1" stops this signature from being valid for anything else.
 */
export function certificateBytes(c: Omit<Certificate, "signature">): Buffer {
  return Buffer.from(
    JSON.stringify([
      "cert-v1",
      c.email,
      c.userId,
      c.encPublicKey,
      c.signPublicKey,
      c.issuedAt,
      c.expiresAt,
    ]),
    "utf8",
  );
}

/** Signs a certificate. `signingKey` is the Ed25519 private key as base64 pkcs8. */
export function issueCertificate(
  { email, userId, encPublicKey, signPublicKey }: Subject,
  signingKey: string,
  now: number,
): Certificate {
  const key = createPrivateKey({
    key: Buffer.from(signingKey, "base64"),
    format: "der",
    type: "pkcs8",
  });
  if (key.asymmetricKeyType !== "ed25519") throw new Error("CA_SIGNING_KEY must be Ed25519");
  const body = {
    email,
    userId,
    encPublicKey,
    signPublicKey,
    issuedAt: now,
    expiresAt: now + CERTIFICATE_LIFETIME_MS,
  };
  return { ...body, signature: sign(null, certificateBytes(body), key).toString("base64") };
}
