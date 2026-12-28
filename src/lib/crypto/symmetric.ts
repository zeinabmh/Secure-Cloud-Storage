import { chunkAAD, nameAAD } from "./aad";

const CHUNK_SIZE = 1024 * 1024; // One MiB in bytes.
type Bytes = Uint8Array<ArrayBuffer>;
export type Encrypted = { iv: Bytes; ct: Bytes };

// Call once per file version. Zee's wrapFileKey needs an extractable key.
export function generateFileKey() {
  return crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
}

// Both encryption and decryption must use identical settings.
function settings(key: CryptoKey, iv: Bytes, aad: Bytes) {
  if (key.algorithm.name !== "AES-GCM" || !("length" in key.algorithm) || key.algorithm.length !== 256) {
    throw new Error("Expected an AES-256-GCM key");
  }
  if (iv.length !== 12) throw new Error("Expected a 12-byte IV");
  return { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 };
}

export async function encryptChunk(key: CryptoKey, data: Bytes, aad: Bytes): Promise<Encrypted> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const result = await crypto.subtle.encrypt(settings(key, iv, aad), key, data);
  // Web Crypto already appends the 16-byte tag to the ciphertext.
  return { iv, ct: new Uint8Array(result) };
}

export async function decryptChunk(key: CryptoKey, part: Encrypted, aad: Bytes) {
  // A failed tag check rejects the promise instead of returning plaintext.
  const result = await crypto.subtle.decrypt(settings(key, part.iv, aad), key, part.ct);
  return new Uint8Array(result);
}

export async function encryptFile(key: CryptoKey, file: Blob, fileId: string, version: number) {
  // Even an empty file needs one authenticated chunk.
  const count = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));
  const chunks: Encrypted[] = [];
  for (let i = 0; i < count; i++) {
    const start = i * CHUNK_SIZE;
    const slice = file.slice(start, start + CHUNK_SIZE);
    const data = new Uint8Array(await slice.arrayBuffer());
    const aad = chunkAAD(fileId, version, i, i === count - 1);
    chunks.push(await encryptChunk(key, data, aad));
  }
  return chunks;
}

export async function decryptFile(key: CryptoKey, chunks: Encrypted[], fileId: string, version: number) {
  if (chunks.length === 0) throw new Error("Missing file chunks");
  const parts: Bytes[] = [];
  for (const [i, chunk] of chunks.entries()) {
    const aad = chunkAAD(fileId, version, i, i === chunks.length - 1);
    parts.push(await decryptChunk(key, chunk, aad));
  }
  return new Blob(parts);
}

export function encryptName(key: CryptoKey, name: string, fileId: string, version: number) {
  const data = new TextEncoder().encode(name);
  return encryptChunk(key, data, nameAAD(fileId, version));
}

export async function decryptName(key: CryptoKey, part: Encrypted, fileId: string, version: number) {
  const data = await decryptChunk(key, part, nameAAD(fileId, version));
  return new TextDecoder("utf-8", { fatal: true }).decode(data);
}
