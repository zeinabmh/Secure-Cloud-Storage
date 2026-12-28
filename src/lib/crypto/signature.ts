import { encodeB64 } from "@/lib/auth/browserBinary";
import type { Encrypted } from "./symmetric";

const hash = async (bytes: Uint8Array<ArrayBuffer>) =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

// Each fixed-width digest covers the IV and tagged ciphertext, in file order.
export async function buildSignedData(
  chunks: Encrypted[], fileId: string, version: number, ownerId: string, name: Encrypted,
) {
  if (!chunks.length) throw new Error("Blocked");
  const hashes: string[] = [];
  for (const {iv, ct} of chunks) {
    const bytes = new Uint8Array(iv.length + ct.length);
    bytes.set(iv);
    bytes.set(ct, iv.length);
    hashes.push(encodeB64(await hash(bytes)));
  }
  return signedManifest(hashes,fileId,version,ownerId,name);
}

export function signedManifest(hashes:string[], fileId:string, version:number, ownerId:string, name:Encrypted) {
  return hash(new TextEncoder().encode(JSON.stringify([
    "file-v1", hashes, fileId, version, ownerId, encodeB64(name.iv), encodeB64(name.ct),
  ])));
}

export async function signFile(key: CryptoKey, data: Uint8Array<ArrayBuffer>) {
  return new Uint8Array(await crypto.subtle.sign("Ed25519", key, data));
}

export function verifyFile(key: CryptoKey, signature: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>) {
  return crypto.subtle.verify("Ed25519", key, signature, data);
}
