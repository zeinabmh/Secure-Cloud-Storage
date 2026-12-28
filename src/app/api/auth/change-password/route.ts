import { createHash } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import clientPromise from "@/lib/db";
import { getSessionsCollection, getUsersCollection } from "@/lib/auth/db";
import { decodeB64Field, toBuffer } from "@/lib/auth/binary";
import { createSession, requireSession } from "@/lib/auth/session";
import { verifyAuthKey } from "@/lib/auth/verifyAuthKey";

const MAX_LOCKED_KEY_CT_BYTES = 1024; // same sanity bound as registration

interface ChangePasswordBody {
  oldAuthKey?: unknown;
  newSalt?: unknown;
  newAuthKey?: unknown;
  newEncPrivateKey?: { iv?: unknown; ct?: unknown };
  newSignPrivateKey?: { iv?: unknown; ct?: unknown };
}

function badRequest() {
  return NextResponse.json({ error: "Invalid request" }, { status: 400 });
}

export async function POST(request: NextRequest) {
  // The user ID comes only from the session, never from the request body.
  const session = await requireSession();
  if (!session) {
    return NextResponse.json({ error: "Not signed in" }, { status: 401 });
  }
  const { userId } = session;

  let body: ChangePasswordBody | null;
  try {
    body = await request.json();
  } catch {
    return badRequest();
  }

  const oldAuthKey = decodeB64Field(body?.oldAuthKey, { exactBytes: 32 });
  const newSalt = decodeB64Field(body?.newSalt, { exactBytes: 16 });
  const newAuthKey = decodeB64Field(body?.newAuthKey, { exactBytes: 32 });
  const encIv = decodeB64Field(body?.newEncPrivateKey?.iv, { exactBytes: 12 });
  const encCt = decodeB64Field(body?.newEncPrivateKey?.ct, { maxBytes: MAX_LOCKED_KEY_CT_BYTES });
  const signIv = decodeB64Field(body?.newSignPrivateKey?.iv, { exactBytes: 12 });
  const signCt = decodeB64Field(body?.newSignPrivateKey?.ct, { maxBytes: MAX_LOCKED_KEY_CT_BYTES });

  if (!oldAuthKey || !newSalt || !newAuthKey || !encIv || !encCt || !signIv || !signCt) {
    return badRequest();
  }

  // A stolen session cookie alone must not be enough to change the password.
  const result = await verifyAuthKey(userId, oldAuthKey);
  if (result.status === "limited") {
    return NextResponse.json({ error: "Too many attempts. Try again later." }, { status: 429 });
  }
  if (result.status === "invalid") {
    return NextResponse.json({ error: "Current password is incorrect" }, { status: 403 });
  }
  const { user } = result;

  // Re-locking the same key bytes always gives the same ciphertext length.
  // The server can't check the contents, but this stops a malformed request
  // from overwriting the only copy of the user's keys with obvious garbage.
  if (
    encCt.length !== toBuffer(user.encPrivateKey.ct).length ||
    signCt.length !== toBuffer(user.signPrivateKey.ct).length
  ) {
    return badRequest();
  }

  const newAuthKeyHash = createHash("sha256").update(newAuthKey).digest();

  // Fetched before the transaction because these may create indexes.
  const users = await getUsersCollection();
  const sessions = await getSessionsCollection();
  const client = await clientPromise;

  // One transaction: the password can't change while old sessions (possibly
  // a thief's) survive, and sessions aren't dropped if the update fails.
  const updated = await client.withSession((dbSession) =>
    dbSession.withTransaction(async () => {
      // Public keys and wrapped file keys are untouched: the key pairs are
      // the same, only the lock around the private halves is new. Matching
      // on the hash we just verified stops two simultaneous changes from
      // overwriting each other.
      const { matchedCount } = await users.updateOne(
        { _id: userId, authKeyHash: user.authKeyHash },
        {
          $set: {
            salt: newSalt,
            authKeyHash: newAuthKeyHash,
            encPrivateKey: { iv: encIv, ct: encCt },
            signPrivateKey: { iv: signIv, ct: signCt },
          },
        },
        { session: dbSession },
      );
      if (matchedCount === 0) return false;

      await sessions.deleteMany({ userId }, { session: dbSession });
      return true;
    }),
  );

  if (!updated) {
    return NextResponse.json(
      { error: "Your password was changed somewhere else. Sign in again." },
      { status: 409 },
    );
  }

  // New random token, so the old cookie value is dead even on this device.
  await createSession(userId);

  return NextResponse.json({});
}
