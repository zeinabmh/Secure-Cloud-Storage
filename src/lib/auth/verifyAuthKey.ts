import { createHash, timingSafeEqual } from "node:crypto";
import { getUsersCollection, type UserDoc } from "./db";
import { toBuffer } from "./binary";
import { isRateLimited, recordEvent, resetBucket } from "./rateLimit";

const FAILURE_LIMIT = 5;
const WINDOW_MINUTES = 15;

export type VerifyAuthKeyResult =
  | { status: "ok"; user: UserDoc }
  | { status: "limited" }
  | { status: "invalid" };

/**
 * Re-checks the current password (via its authKey) for a user who already
 * has a session, so a stolen cookie alone isn't enough for sensitive actions.
 *
 * Every caller shares one failure bucket per user: separate buckets per route
 * would multiply the number of guesses an attacker gets. The bucket is also
 * separate from login's, so failures here can't lock the user out of login.
 */
export async function verifyAuthKey(
  userId: string,
  authKey: Buffer,
): Promise<VerifyAuthKeyResult> {
  const bucket = `password-check:user:${userId}`;
  if (await isRateLimited(bucket, FAILURE_LIMIT)) return { status: "limited" };

  const users = await getUsersCollection();
  const user = await users.findOne({ _id: userId });

  const computedHash = createHash("sha256").update(authKey).digest();
  // Constant-time comparison: response time doesn't reveal how many leading
  // bytes of the hash matched.
  if (!user || !timingSafeEqual(toBuffer(user.authKeyHash), computedHash)) {
    await recordEvent(bucket, WINDOW_MINUTES);
    return { status: "invalid" };
  }

  await resetBucket(bucket);
  return { status: "ok", user };
}
