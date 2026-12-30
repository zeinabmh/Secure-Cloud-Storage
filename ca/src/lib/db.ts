import { MongoClient, type Binary, type Collection } from "mongodb";
import type { Subject } from "./certificate";
import { requireEnv } from "./env";

/** A request waiting for its code. The certificate is issued from these values. */
export interface PendingDoc extends Subject {
  _id: string; // random request ID, known only to the browser that asked
  codeHash: Buffer | Binary;
  attempts: number;
  expiresAt: Date;
}

export interface RateLimitDoc {
  _id: string;
  count: number;
  expiresAt: Date;
}

interface Collections {
  pending: Collection<PendingDoc>;
  rateLimits: Collection<RateLimitDoc>;
}

// On globalThis so hot reloads in development reuse the connection.
const cache = globalThis as { _caCollections?: Promise<Collections> };

async function connect(): Promise<Collections> {
  const db = (await new MongoClient(requireEnv("MONGODB_URI")).connect()).db();
  const pending = db.collection<PendingDoc>("pendingRequests");
  const rateLimits = db.collection<RateLimitDoc>("rateLimits");
  await Promise.all([
    pending.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
    rateLimits.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
  ]);
  return { pending, rateLimits };
}

export function getCollections(): Promise<Collections> {
  cache._caCollections ??= connect().catch((error) => {
    cache._caCollections = undefined; // so the next request tries again
    throw error;
  });
  return cache._caCollections;
}
