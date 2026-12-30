import type { Certificate } from "@/lib/crypto/certificate";
import { b64ToBuffer, bufferToB64, decodeB64Field, isNonEmptyString, toBuffer } from "./binary";
import type { CertificateDoc } from "./db";

/** Checks the shape of a certificate from a request. Returns null if it's wrong. */
export function parseCertificate(value: unknown): Certificate | null {
  if (typeof value !== "object" || value === null) return null;
  const c = value as Record<string, unknown>;
  const encPublicKey = decodeB64Field(c.encPublicKey, { exactBytes: 32 });
  const signPublicKey = decodeB64Field(c.signPublicKey, { exactBytes: 32 });
  const signature = decodeB64Field(c.signature, { exactBytes: 64 });
  if (!encPublicKey || !signPublicKey || !signature) return null;
  if (!isNonEmptyString(c.email) || !isNonEmptyString(c.userId)) return null;
  if (!Number.isSafeInteger(c.issuedAt) || !Number.isSafeInteger(c.expiresAt)) return null;
  return {
    email: c.email,
    userId: c.userId,
    encPublicKey: bufferToB64(encPublicKey),
    signPublicKey: bufferToB64(signPublicKey),
    issuedAt: c.issuedAt as number,
    expiresAt: c.expiresAt as number,
    signature: bufferToB64(signature),
  };
}

export function certificateToDoc(c: Certificate): CertificateDoc {
  return {
    ...c,
    encPublicKey: b64ToBuffer(c.encPublicKey),
    signPublicKey: b64ToBuffer(c.signPublicKey),
    signature: b64ToBuffer(c.signature),
  };
}

/** For API responses. Null means the user has no certificate. */
export function certificateToJson(doc: CertificateDoc | undefined): Certificate | null {
  if (!doc) return null;
  return {
    email: doc.email,
    userId: doc.userId,
    encPublicKey: bufferToB64(toBuffer(doc.encPublicKey)),
    signPublicKey: bufferToB64(toBuffer(doc.signPublicKey)),
    issuedAt: doc.issuedAt,
    expiresAt: doc.expiresAt,
    signature: bufferToB64(toBuffer(doc.signature)),
  };
}
