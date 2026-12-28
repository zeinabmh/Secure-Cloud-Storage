import type { NextRequest } from "next/server";
import { getRateLimitsCollection } from "./db";

/**
 * Generalized, bucket-keyed rate limiter — not login-specific. Callers
 * build their own bucket key strings (e.g. "login:email:<email>",
 * "login:ip:<ip>", "register:ip:<ip>") so the same mechanism backs multiple,
 * independently-expiring limits without duplicating this logic per use.
 *
 * This is a fixed window, not a sliding one: the first event in a window
 * sets expiresAt once; later events in the same window only increment the
 * count, they don't push expiresAt out further. A Mongo TTL index deletes
 * the bucket document once expiresAt passes, which is what resets the
 * window — there's no separate cleanup job.
 *
 * Returns the count including this event. Increment and read are one atomic
 * operation, so parallel requests each get a different number.
 */
export async function recordEvent(bucketKey: string, windowMinutes: number): Promise<number> {
  const rateLimits = await getRateLimitsCollection();
  const expiresAt = new Date(Date.now() + windowMinutes * 60_000);
  const doc = await rateLimits.findOneAndUpdate(
    { _id: bucketKey },
    { $inc: { count: 1 }, $setOnInsert: { expiresAt } },
    { upsert: true, returnDocument: "after" },
  );
  return doc?.count ?? 1;
}

export async function isRateLimited(bucketKey: string, limit: number): Promise<boolean> {
  const rateLimits = await getRateLimitsCollection();
  const doc = await rateLimits.findOne({ _id: bucketKey });
  return (doc?.count ?? 0) >= limit;
}

export async function resetBucket(bucketKey: string): Promise<void> {
  const rateLimits = await getRateLimitsCollection();
  await rateLimits.deleteOne({ _id: bucketKey });
}

/**
 * Best-effort client IP for rate-limit bucketing. Reads the header Vercel
 * (this project's deploy target, per CLAUDE.md) sets on every request.
 * Falls back to a single shared "unknown" bucket when it's absent, e.g.
 * local dev without a proxy in front — fine for a course project, but worth
 * knowing: it means everyone on localhost shares one IP-rate-limit bucket.
 */
export function getClientIp(request: NextRequest): string {
  const forwardedFor = request.headers.get("x-forwarded-for");
  if (!forwardedFor) return "unknown";
  const [first] = forwardedFor.split(",");
  return first.trim() || "unknown";
}
