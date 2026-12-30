import { NextResponse, type NextRequest } from "next/server";
import { certificateToJson } from "@/lib/auth/certificate";
import { getUsersCollection } from "@/lib/auth/db";
import { bufferToB64, isNonEmptyString, toBuffer } from "@/lib/auth/binary";
import { recordEvent } from "@/lib/auth/rateLimit";
import { requireSession } from "@/lib/auth/session";

const MAX_EMAIL_LENGTH = 254;
const LOOKUP_LIMIT = 20;
const WINDOW_MINUTES = 15;

/**
 * Finds a user's public keys by email, for sharing.
 *
 * KNOWN LIMITATION (see AI_USAGE.md): this tells signed-in users whether an
 * email has an account. Sharing by email can't avoid that; the per-user rate
 * limit is what slows down bulk checking.
 */
export async function POST(request: NextRequest) {
  const session = await requireSession();
  if (!session) {
    return NextResponse.json({ error: "Not signed in" }, { status: 401 });
  }

  let body: { email?: unknown } | null;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }
  const rawEmail = body?.email;
  if (!isNonEmptyString(rawEmail) || rawEmail.length > MAX_EMAIL_LENGTH) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  // Every lookup counts, not just misses: a hit also reveals that an email
  // exists. The count is taken atomically, so a burst of parallel requests
  // can't slip past the limit.
  const count = await recordEvent(`lookup:user:${session.userId}`, WINDOW_MINUTES);
  if (count > LOOKUP_LIMIT) {
    return NextResponse.json({ error: "Too many lookups. Try again later." }, { status: 429 });
  }

  const users = await getUsersCollection();
  const user = await users.findOne(
    { email: rawEmail.trim().toLowerCase() },
    { projection: { encPublicKey: 1, signPublicKey: 1, certificate: 1 } },
  );
  if (!user) {
    return NextResponse.json({ error: "No user with that email" }, { status: 404 });
  }

  return NextResponse.json({
    userId: user._id,
    encPublicKey: bufferToB64(toBuffer(user.encPublicKey)),
    signPublicKey: bufferToB64(toBuffer(user.signPublicKey)),
    certificate: certificateToJson(user.certificate),
  });
}
