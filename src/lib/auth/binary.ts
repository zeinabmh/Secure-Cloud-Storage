import type { Binary } from "mongodb";

// Pure helpers — no I/O, no env access — so they're directly unit-testable
// without mocking Mongo or the network. Used by the auth route handlers to
// move between the base64 strings JSON transport requires and the Buffers
// Mongo stores as BinData (per CLAUDE.md: "Store binary as BinData, use
// base64 only for transport").

/**
 * A Buffer inserted into Mongo comes back out of a query as a BSON `Binary`
 * wrapper, not a plain Buffer — this normalizes either shape back to Buffer.
 */
export function toBuffer(value: Buffer | Binary): Buffer {
  return Buffer.isBuffer(value) ? value : Buffer.from(value.buffer);
}

export function bufferToB64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

export function b64ToBuffer(value: string): Buffer {
  return Buffer.from(value, "base64");
}

// crypto.randomUUID() always produces version-4 UUIDs, so this checks the
// version/variant nibbles rather than accepting any vaguely UUID-shaped
// string — it's specifically validating "did the client actually send a
// randomUUID() output," not UUIDs in general.
const UUID_V4_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isValidUuid(value: unknown): value is string {
  return typeof value === "string" && UUID_V4_PATTERN.test(value);
}

export function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

export interface DecodeB64Options {
  /** Decoded byte length must equal exactly this. */
  exactBytes?: number;
  /** Decoded byte length must not exceed this. */
  maxBytes?: number;
}

/**
 * Decodes a base64 field from an untrusted JSON body, returning null (never
 * throwing) if the value isn't a non-empty string or its decoded length is
 * out of bounds. This is deliberately a basic shape check — a cheap defense
 * against obviously malformed input — not a full canonical-base64 validator.
 */
export function decodeB64Field(value: unknown, options: DecodeB64Options = {}): Buffer | null {
  if (!isNonEmptyString(value)) return null;

  const buf = Buffer.from(value, "base64");
  if (buf.length === 0) return null;

  if (options.exactBytes !== undefined && buf.length !== options.exactBytes) return null;
  if (options.maxBytes !== undefined && buf.length > options.maxBytes) return null;

  return buf;
}
