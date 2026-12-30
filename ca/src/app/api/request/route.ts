import { randomUUID } from "node:crypto";
import { CODE_LIFETIME_MS, generateCode, hashCode } from "../../../lib/codes";
import { getCollections } from "../../../lib/db";
import { sendCode } from "../../../lib/email";
import { requireEnv } from "../../../lib/env";
import { jsonPost, OPTIONS, PublicError } from "../../../lib/http";
import { isOverLimit } from "../../../lib/rateLimit";

export { OPTIONS };

const EMAIL_LIMIT = 5;
const IP_LIMIT = 20;
const WINDOW_MINUTES = 60;

const EMAIL_PATTERN = /^[^\s@,;<>"]+@[^\s@,;<>"]+$/;
const UUID_V4_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** Accepts only the one standard base64 spelling of 32 bytes. */
function isPublicKey(value: unknown): value is string {
  if (typeof value !== "string" || value.length !== 44) return false;
  const bytes = Buffer.from(value, "base64");
  return bytes.length === 32 && bytes.toString("base64") === value;
}

/** Stores the keys to certify and emails a code to the address they claim. */
export const POST = jsonPost(async (body, request) => {
  const { userId, encPublicKey, signPublicKey } = body;
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  if (
    email.length > 254 ||
    !EMAIL_PATTERN.test(email) ||
    typeof userId !== "string" ||
    !UUID_V4_PATTERN.test(userId) ||
    !isPublicKey(encPublicKey) ||
    !isPublicKey(signPublicKey)
  ) {
    throw new PublicError(400, "Invalid request");
  }

  // Vercel sets this header itself, so a client can't choose its own value.
  const ip = request.headers.get("x-forwarded-for")?.split(",")[0].trim() || "unknown";
  if (
    (await isOverLimit(`request:ip:${ip}`, IP_LIMIT, WINDOW_MINUTES)) ||
    (await isOverLimit(`request:email:${email}`, EMAIL_LIMIT, WINDOW_MINUTES))
  ) {
    throw new PublicError(429, "Too many codes requested. Try again in an hour.");
  }

  const requestId = randomUUID();
  const code = generateCode();
  const { pending } = await getCollections();
  await pending.insertOne({
    _id: requestId,
    email,
    userId,
    encPublicKey,
    signPublicKey,
    codeHash: hashCode(requestId, code, requireEnv("CODE_SECRET")),
    attempts: 0,
    expiresAt: new Date(Date.now() + CODE_LIFETIME_MS),
  });

  try {
    await sendCode(email, code);
  } catch (error) {
    await pending.deleteOne({ _id: requestId });
    console.error("Sending a code failed:", error instanceof Error ? error.name : "unknown");
    throw new PublicError(502, "Couldn't send the code. Try again later.");
  }
  return { status: 202, body: { requestId } };
});
