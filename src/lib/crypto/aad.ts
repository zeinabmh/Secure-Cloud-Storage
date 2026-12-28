const encoder = new TextEncoder();

// Fixed array order gives both sides exactly the same UTF-8 bytes.
export function chunkAAD(fileId: string, version: number, index: number, isLast: boolean) {
  return encoder.encode(JSON.stringify([fileId, version, index, isLast]));
}

export function nameAAD(fileId: string, version: number) {
  return encoder.encode(JSON.stringify([fileId, version, "name"]));
}
