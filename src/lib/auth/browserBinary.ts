// Browser-side base64 helpers for the register/login pages — deliberately
// not using Node's Buffer (src/lib/auth/binary.ts's server-side equivalent),
// since that's not meant to ship in the client bundle. btoa/atob operate on
// "binary strings" (one JS string char per byte), hence the loop below.

export function encodeB64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function decodeB64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
