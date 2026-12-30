import type { Binary, Collection } from "mongodb";
import clientPromise from "@/lib/db";

// These are server-only collection shapes for the auth domain. Distinct from
// the client-side in-memory session in src/lib/crypto/keystore.ts — that one
// holds unlocked CryptoKeys in a browser tab; these are MongoDB documents on
// the server.

/**
 * The CA's certificate, whole. Rebuilding it from the user's own fields would
 * hide a mismatch: it would look like a bad signature instead.
 */
export interface CertificateDoc {
  email: string;
  userId: string;
  encPublicKey: Buffer | Binary;
  signPublicKey: Buffer | Binary;
  issuedAt: number; // milliseconds, exactly as signed
  expiresAt: number;
  signature: Buffer | Binary;
}

export interface UserDoc {
  _id: string; // client-generated crypto.randomUUID(), not a Mongo ObjectId
  email: string; // lowercased + trimmed, unique
  salt: Buffer;
  authKeyHash: Buffer; // SHA-256(authKey) — never authKey itself
  encPublicKey: Buffer;
  signPublicKey: Buffer;
  encPrivateKey: { iv: Buffer; ct: Buffer };
  signPrivateKey: { iv: Buffer; ct: Buffer };
  createdAt: Date;
  certificate?: CertificateDoc; // only with the simulated CA
}

export interface SessionDoc {
  _id: Buffer; // SHA-256(raw session token) — the raw token is only ever the cookie value
  userId: string;
  expiresAt: Date;
}

export interface RateLimitDoc {
  _id: string; // bucket key, e.g. "login:email:<email>" or "login:ip:<ip>"
  count: number;
  expiresAt: Date;
}

// Each ensureIndexes promise runs at most once per server process — Mongo's
// createIndex is a no-op if an identical index already exists, but there's
// no need to re-issue the call on every request.
let usersIndexesReady: Promise<unknown> | null = null;
let sessionsIndexesReady: Promise<unknown> | null = null;
let rateLimitsIndexesReady: Promise<unknown> | null = null;

export async function getUsersCollection(): Promise<Collection<UserDoc>> {
  const db = (await clientPromise).db();
  const collection = db.collection<UserDoc>("users");
  usersIndexesReady ??= collection.createIndex({ email: 1 }, { unique: true });
  await usersIndexesReady;
  return collection;
}

export async function getSessionsCollection(): Promise<Collection<SessionDoc>> {
  const db = (await clientPromise).db();
  const collection = db.collection<SessionDoc>("sessions");
  sessionsIndexesReady ??= collection.createIndex(
    { expiresAt: 1 },
    { expireAfterSeconds: 0 },
  );
  await sessionsIndexesReady;
  return collection;
}

export async function getRateLimitsCollection(): Promise<Collection<RateLimitDoc>> {
  const db = (await clientPromise).db();
  const collection = db.collection<RateLimitDoc>("rateLimits");
  rateLimitsIndexesReady ??= collection.createIndex(
    { expiresAt: 1 },
    { expireAfterSeconds: 0 },
  );
  await rateLimitsIndexesReady;
  return collection;
}
