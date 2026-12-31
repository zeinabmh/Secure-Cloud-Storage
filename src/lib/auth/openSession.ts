import { importPublicKeyRaw } from "@/lib/crypto/asymmetric";
import {
  assertKeyPairsMatch,
  recoverPublicKey,
  unlockPrivateKey,
  type LockedKey,
  type Session,
} from "@/lib/crypto/keystore";
import { decodeB64 } from "./browserBinary";

interface LockedKeyPayload {
  iv: string;
  ct: string;
}

export interface LoginResponse {
  userId: string;
  encPublicKey: string;
  signPublicKey: string;
  encPrivateKey: LockedKeyPayload;
  signPrivateKey: LockedKeyPayload;
}

const decodeLocked = (k: LockedKeyPayload): LockedKey => ({
  iv: decodeB64(k.iv),
  ct: decodeB64(k.ct),
});

/**
 * Turns the login response into a session. Throws if a private key doesn't
 * unlock (wrong password or tampered data).
 *
 * The private keys are protected by AES-GCM, but the public keys are just
 * whatever the server sent. If those don't match, or can't even be read, they
 * are thrown away: the session gets public keys computed from the user's own
 * private keys, and is in safe mode.
 */
export async function openSession(data: LoginResponse, kek: CryptoKey): Promise<Session> {
  const { userId } = data;
  const lockedEnc = decodeLocked(data.encPrivateKey);
  const lockedSign = decodeLocked(data.signPrivateKey);
  const encContext = { userId, type: "encPrivateKey" };
  const signContext = { userId, type: "signPrivateKey" };

  const encPrivateKey = await unlockPrivateKey(lockedEnc, kek, encContext, "X25519", ["deriveBits"]);
  const signPrivateKey = await unlockPrivateKey(lockedSign, kek, signContext, "Ed25519", ["sign"]);

  try {
    const session = {
      userId,
      encPrivateKey,
      signPrivateKey,
      encPublicKey: await importPublicKeyRaw(decodeB64(data.encPublicKey), "X25519"),
      signPublicKey: await importPublicKeyRaw(decodeB64(data.signPublicKey), "Ed25519"),
    };
    await assertKeyPairsMatch(session);
    return session;
  } catch {
    return {
      userId,
      encPrivateKey,
      signPrivateKey,
      encPublicKey: await recoverPublicKey(lockedEnc, kek, encContext, "X25519"),
      signPublicKey: await recoverPublicKey(lockedSign, kek, signContext, "Ed25519"),
      safeMode: true,
    };
  }
}
