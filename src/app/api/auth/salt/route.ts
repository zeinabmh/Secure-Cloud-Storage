import { NextResponse, type NextRequest } from "next/server";
import { getUsersCollection } from "@/lib/auth/db";
import { bufferToB64, isNonEmptyString, toBuffer } from "@/lib/auth/binary";
import { deriveFakeSalt } from "@/lib/auth/fakeSalt";
import { requireSession } from "@/lib/auth/session";

const MAX_EMAIL_LENGTH = 254;

/**
 * The signed-in user's own salt, for password change (the browser session
 * holds a userId, not an email). Not a new exposure: POST below already gives
 * the salt to anyone who knows the email.
 */
export async function GET() {
  const session = await requireSession();
  const users = await getUsersCollection();
  const user =
    session && (await users.findOne({ _id: session.userId }, { projection: { salt: 1 } }));
  if (!user) {
    return NextResponse.json({ error: "Not signed in" }, { status: 401 });
  }
  return NextResponse.json({ salt: bufferToB64(toBuffer(user.salt)) });
}

export async function POST(request: NextRequest) {
  let body: { email?: unknown };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  if (!isNonEmptyString(body.email) || body.email.length > MAX_EMAIL_LENGTH) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  const email = body.email.trim().toLowerCase();

  // Always 200 with a salt, real or fake — this endpoint deliberately never
  // returns 404 for an unknown email. A 404 here would itself be the
  // enumeration leak this whole fake-salt mechanism exists to avoid.
  const users = await getUsersCollection();
  const user = await users.findOne({ email }, { projection: { salt: 1 } });

  let salt: Buffer;
  if (user) {
    salt = toBuffer(user.salt);
  } else {
    const secret = process.env.AUTH_SALT_SECRET;
    if (!secret) {
      throw new Error("Missing AUTH_SALT_SECRET environment variable (see .env.local.example)");
    }
    salt = deriveFakeSalt(email, secret);
  }

  return NextResponse.json({ salt: bufferToB64(salt) });
}
