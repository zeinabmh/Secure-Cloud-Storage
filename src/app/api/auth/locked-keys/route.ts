import { NextResponse, type NextRequest } from "next/server";
import { bufferToB64, decodeB64Field, toBuffer } from "@/lib/auth/binary";
import { requireSession } from "@/lib/auth/session";
import { verifyAuthKey } from "@/lib/auth/verifyAuthKey";

/**
 * Returns the session user's locked private keys, but only after re-checking
 * the current password. With the cookie alone, a thief could download the
 * locked keys and guess the password offline, where no rate limit applies.
 */
export async function POST(request: NextRequest) {
  const session = await requireSession();
  if (!session) {
    return NextResponse.json({ error: "Not signed in" }, { status: 401 });
  }

  let body: { authKey?: unknown } | null;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  const authKey = decodeB64Field(body?.authKey, { exactBytes: 32 });
  if (!authKey) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  const result = await verifyAuthKey(session.userId, authKey);
  if (result.status === "limited") {
    return NextResponse.json({ error: "Too many attempts. Try again later." }, { status: 429 });
  }
  if (result.status === "invalid") {
    return NextResponse.json({ error: "Current password is incorrect" }, { status: 403 });
  }

  const { user } = result;
  return NextResponse.json({
    userId: user._id,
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
