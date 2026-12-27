import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import { getUsersCollection } from "@/lib/auth/db";
import { bufferToB64, decodeB64Field, isNonEmptyString, toBuffer } from "@/lib/auth/binary";
import { getClientIp, isRateLimited, recordEvent, resetBucket } from "@/lib/auth/rateLimit";
import { createSession } from "@/lib/auth/session";

const EMAIL_LIMIT = 5;
const IP_LIMIT = 20;
const WINDOW_MINUTES = 15;

// Fixed at module load, independent of any request — used so the
// "user not found" path still runs a full timingSafeEqual comparison
// instead of short-circuiting, keeping its rough timing close to the
// "wrong password" path. This narrows, but doesn't perfectly close, a
// timing side channel for discovering which emails are registered.
const DUMMY_HASH = randomBytes(32);

export async function POST(request: NextRequest) {
  let body: { email?: unknown; authKey?: unknown };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  const authKey = decodeB64Field(body.authKey, { exactBytes: 32 });
  if (!isNonEmptyString(body.email) || !authKey) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  const email = body.email.trim().toLowerCase();
  const ip = getClientIp(request);
  const emailBucket = `login:email:${email}`;
  const ipBucket = `login:ip:${ip}`;

  if ((await isRateLimited(emailBucket, EMAIL_LIMIT)) || (await isRateLimited(ipBucket, IP_LIMIT))) {
    return NextResponse.json(
      { error: "Too many attempts. Try again later." },
      { status: 429 },
    );
  }

  const users = await getUsersCollection();
  const user = await users.findOne({ email });

  const computedHash = createHash("sha256").update(authKey).digest();
  const storedHash = user ? toBuffer(user.authKeyHash) : DUMMY_HASH;
  // Always runs, even when there's no user, for the timing reason above.
  const hashesEqual = timingSafeEqual(storedHash, computedHash);
  const authenticated = user !== null && hashesEqual;

  if (!authenticated) {
    await recordEvent(emailBucket, WINDOW_MINUTES);
    await recordEvent(ipBucket, WINDOW_MINUTES);
    // Same generic message whether the email doesn't exist or the password
    // is wrong — CLAUDE.md's rule: never let the error distinguish the two.
    return NextResponse.json({ error: "Invalid email or password" }, { status: 401 });
  }

  // Only the email bucket resets on success. The IP bucket deliberately
  // does NOT reset here: if it did, an attacker guessing a victim's
  // password could reset their own IP's failure count any time by logging
  // into an account they control from the same IP, making the per-IP limit
  // free to bypass. Resetting the email bucket is fine — that only benefits
  // the one account that was just legitimately authenticated.
  await resetBucket(emailBucket);

  await createSession(user._id);

  return NextResponse.json({
    userId: user._id,
    encPublicKey: bufferToB64(toBuffer(user.encPublicKey)),
    signPublicKey: bufferToB64(toBuffer(user.signPublicKey)),
    encPrivateKey: {
      iv: bufferToB64(toBuffer(user.encPrivateKey.iv)),
      ct: bufferToB64(toBuffer(user.encPrivateKey.ct)),
    },
    signPrivateKey: {
      iv: bufferToB64(toBuffer(user.signPrivateKey.iv)),
      ct: bufferToB64(toBuffer(user.signPrivateKey.ct)),
    },
  });
}
