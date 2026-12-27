import { createHash } from "node:crypto";
import { MongoServerError } from "mongodb";
import { NextResponse, type NextRequest } from "next/server";
import { getUsersCollection } from "@/lib/auth/db";
import { decodeB64Field, isNonEmptyString, isValidUuid } from "@/lib/auth/binary";
import { getClientIp, isRateLimited, recordEvent } from "@/lib/auth/rateLimit";
import { createSession } from "@/lib/auth/session";

// Generous upper bound on the locked-private-key ciphertext size — pkcs8
// X25519/Ed25519 private keys are under 100 bytes raw, so even with the
// 16-byte GCM tag this has a lot of headroom. It's not a tight fit on
// purpose: this is just a sanity check against garbage/abuse, not a strict
// protocol constraint.
const MAX_LOCKED_KEY_CT_BYTES = 1024;
const MAX_EMAIL_LENGTH = 254;

// Probing many emails to see which ones already have accounts is the real
// risk here — not an isolated login, but enough register attempts from one
// source. Generous on purpose (register is a legitimate thing to do often
// from the same network), but still a backstop.
const REGISTER_IP_LIMIT = 20;
const REGISTER_IP_WINDOW_MINUTES = 15;

interface RegisterBody {
  userId: unknown;
  email: unknown;
  salt: unknown;
  authKey: unknown;
  encPublicKey: unknown;
  signPublicKey: unknown;
  encPrivateKey: { iv: unknown; ct: unknown } | undefined;
  signPrivateKey: { iv: unknown; ct: unknown } | undefined;
}

function badRequest(message: string) {
  return NextResponse.json({ error: message }, { status: 400 });
}

export async function POST(request: NextRequest) {
  const ip = getClientIp(request);
  const ipBucket = `register:ip:${ip}`;

  if (await isRateLimited(ipBucket, REGISTER_IP_LIMIT)) {
    return NextResponse.json(
      { error: "Too many attempts. Try again later." },
      { status: 429 },
    );
  }

  let body: RegisterBody;
  try {
    body = await request.json();
  } catch {
    return badRequest("Invalid request");
  }

  if (!isValidUuid(body.userId)) return badRequest("Invalid request");
  if (!isNonEmptyString(body.email) || body.email.length > MAX_EMAIL_LENGTH || !body.email.includes("@")) {
    return badRequest("Invalid request");
  }

  const salt = decodeB64Field(body.salt, { exactBytes: 16 });
  const authKey = decodeB64Field(body.authKey, { exactBytes: 32 });
  const encPublicKey = decodeB64Field(body.encPublicKey, { exactBytes: 32 });
  const signPublicKey = decodeB64Field(body.signPublicKey, { exactBytes: 32 });
  const encPrivateKeyIv = decodeB64Field(body.encPrivateKey?.iv, { exactBytes: 12 });
  const encPrivateKeyCt = decodeB64Field(body.encPrivateKey?.ct, { maxBytes: MAX_LOCKED_KEY_CT_BYTES });
  const signPrivateKeyIv = decodeB64Field(body.signPrivateKey?.iv, { exactBytes: 12 });
  const signPrivateKeyCt = decodeB64Field(body.signPrivateKey?.ct, { maxBytes: MAX_LOCKED_KEY_CT_BYTES });

  if (
    !salt ||
    !authKey ||
    !encPublicKey ||
    !signPublicKey ||
    !encPrivateKeyIv ||
    !encPrivateKeyCt ||
    !signPrivateKeyIv ||
    !signPrivateKeyCt
  ) {
    return badRequest("Invalid request");
  }

  const email = body.email.trim().toLowerCase();
  const userId = body.userId as string;
  const authKeyHash = createHash("sha256").update(authKey).digest();

  const users = await getUsersCollection();

  try {
    await users.insertOne({
      _id: userId,
      email,
      salt,
      authKeyHash,
      encPublicKey,
      signPublicKey,
      encPrivateKey: { iv: encPrivateKeyIv, ct: encPrivateKeyCt },
      signPrivateKey: { iv: signPrivateKeyIv, ct: signPrivateKeyCt },
      createdAt: new Date(),
    });
  } catch (error) {
    if (error instanceof MongoServerError && error.code === 11000) {
      // KNOWN LIMITATION (see AI_USAGE.md): this message confirms the email
      // is already registered, which is a real enumeration leak on this
      // endpoint specifically. Rate-limiting the signal (this branch, per
      // IP) is the mitigation — the message itself is intentionally kept
      // explicit, since hiding it would be unusual, unhelpful UX for a
      // normal "I already have an account" case.
      await recordEvent(ipBucket, REGISTER_IP_WINDOW_MINUTES);
      return NextResponse.json({ error: "Email already registered" }, { status: 409 });
    }
    throw error;
  }

  await createSession(userId);

  return NextResponse.json({ userId }, { status: 201 });
}
