import { MongoClient } from "mongodb";

// Read once at module load. If this throws, it only breaks code paths that
// actually import this module (nothing in Stage 0/1a does yet) — it doesn't
// affect pages that don't touch the database.
const uri = process.env.MONGODB_URI;

if (!uri) {
  throw new Error("Missing MONGODB_URI environment variable (see .env.local.example)");
}

// Augment the global object so the cached client promise survives Next.js's
// module-reloading in dev (see below) instead of being re-declared on every
// hot reload.
declare global {
  var _mongoClientPromise: Promise<MongoClient> | undefined;
}

let clientPromise: Promise<MongoClient>;

if (process.env.NODE_ENV === "development") {
  // Reuse the client across Next.js hot reloads so we don't open a new
  // connection on every edit. Without this, each file save during
  // development would leak another connection to MongoDB Atlas.
  if (!global._mongoClientPromise) {
    global._mongoClientPromise = new MongoClient(uri).connect();
  }
  clientPromise = global._mongoClientPromise;
} else {
  // In production, each server instance just creates one client at startup —
  // no hot-reload concern, so no need for the global cache.
  clientPromise = new MongoClient(uri).connect();
}

// Exported as a promise (not the client directly) so every caller awaits the
// same in-flight connection instead of racing to connect independently.
export default clientPromise;
