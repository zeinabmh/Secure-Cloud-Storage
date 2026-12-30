import { getCollections } from "./db";

/**
 * Counts an event and says whether the bucket is now over its limit. Counting
 * and reading are one atomic operation, so parallel requests can't slip past.
 * Same fixed-window approach as the main app: a TTL index resets the bucket.
 */
export async function isOverLimit(bucket: string, limit: number, windowMinutes: number) {
  const { rateLimits } = await getCollections();
  const doc = await rateLimits.findOneAndUpdate(
    { _id: bucket },
    {
      $inc: { count: 1 },
      $setOnInsert: { expiresAt: new Date(Date.now() + windowMinutes * 60_000) },
    },
    { upsert: true, returnDocument: "after" },
  );
  return (doc?.count ?? 1) > limit;
}
