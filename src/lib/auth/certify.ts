import { exportPublicKeyRaw } from "@/lib/crypto/asymmetric";
import {
  caUrl,
  certificateStatus,
  isSignedByCa,
  type Certificate,
} from "@/lib/crypto/certificate";
import { normalizeEmail } from "@/lib/crypto/contacts";
import { getSession, isSafeMode } from "@/lib/crypto/keystore";
import { encodeB64 } from "./browserBinary";

/** An error whose message can be shown to the user. */
export class CertifyError extends Error {}

const UNAVAILABLE = "The certificate service is unavailable. Try again later.";

async function post(url: string, body: unknown): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new CertifyError(UNAVAILABLE);
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) throw new CertifyError(data?.error ?? UNAVAILABLE);
  return data;
}

// The in-memory keys, which login checked against the private keys. Keys from
// the server could be fake, and we would be asking the CA to certify them.
async function myKeys() {
  const { userId, encPublicKey, signPublicKey } = getSession();
  return {
    userId,
    encPublicKey: await exportPublicKeyRaw(encPublicKey),
    signPublicKey: await exportPublicKeyRaw(signPublicKey),
  };
}

/** Whether this is a current certificate for the signed-in user's own keys. */
export async function isMyCertificate(certificate: Certificate, email: string): Promise<boolean> {
  if (!(await isSignedByCa(certificate))) return false;
  const contact = { ...(await myKeys()), email: normalizeEmail(email) };
  return certificateStatus(certificate, contact, Date.now()) === "valid";
}

export interface MyCertificateStatus {
  email: string;
  /** Only set if it is current and really covers this user's keys. */
  certificate: Certificate | null;
}

/** Loads the signed-in user's certificate from our server and checks it. */
export async function loadMyCertificate(): Promise<MyCertificateStatus> {
  const response = await fetch("/api/users/certificate", { cache: "no-store" });
  if (!response.ok) throw new Error("Couldn't load the certificate");
  const { email, certificate } = (await response.json()) as MyCertificateStatus;
  const isCurrent = certificate !== null && (await isMyCertificate(certificate, email));
  return { email, certificate: isCurrent ? certificate : null };
}

/**
 * Asks the CA to email a code. Goes straight to the CA: if our own server
 * passed the request on, it could swap the keys and get its own certified.
 */
export async function requestCode(email: string): Promise<string> {
  if (isSafeMode()) throw new CertifyError("You can't get a certificate in safe mode.");
  const { userId, encPublicKey, signPublicKey } = await myKeys();
  const data = await post(`${caUrl()}/api/request`, {
    email: normalizeEmail(email),
    userId,
    encPublicKey: encodeB64(encPublicKey),
    signPublicKey: encodeB64(signPublicKey),
  });
  return (data as { requestId: string }).requestId;
}

/** Trades the code for a certificate, checks it, and stores it on our server. */
export async function confirmCode(
  requestId: string,
  code: string,
  email: string,
): Promise<Certificate> {
  const data = await post(`${caUrl()}/api/verify`, { requestId, code: code.trim() });
  const { certificate } = data as { certificate: Certificate };
  if (!(await isMyCertificate(certificate, email))) {
    throw new CertifyError("The certificate doesn't match your keys. It wasn't saved.");
  }
  await post("/api/users/certificate", { certificate });
  return certificate;
}
