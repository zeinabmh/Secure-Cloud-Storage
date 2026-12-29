import { createHash, randomBytes } from "node:crypto";
import { cookies } from "next/headers";
import { getSessionsCollection } from "./db";

// Server-side login session (cookie + MongoDB row) — not to be confused
// with the client-side in-memory key session in src/lib/crypto/keystore.ts.
// That one holds unlocked CryptoKeys in a browser tab; this one is what
// proves a request is authenticated at all.

export const SESSION_COOKIE_NAME = "sc_session";
const SESSION_TTL_DAYS = 7;

function hashToken(token: string): Buffer {
  return createHash("sha256").update(token).digest();
}

/**
 * The actual DB check, given an already-extracted cookie value. Factored
 * out of requireSession() so src/proxy.ts can call it directly: Proxy reads
 * cookies off its NextRequest/NextResponse objects, not via next/headers'
 * cookies() (that API is for Server Components and Route Handlers).
 */
export async function validateSessionToken(
  token: string | undefined,
): Promise<{ userId: string } | null> {
  if (!token) return null;

  const sessions = await getSessionsCollection();
  const session = await sessions.findOne({
    _id: hashToken(token),
    // Belt and suspenders: the TTL index will eventually delete expired rows
    // in the background, but we don't rely on its timing to reject them.
    expiresAt: { $gt: new Date() },
  });
  if (!session) return null;

  return { userId: session.userId };
}

/** For use in Route Handlers and Server Components. */
export async function requireSession(): Promise<{ userId: string } | null> {
  const cookieStore = await cookies();
  return validateSessionToken(cookieStore.get(SESSION_COOKIE_NAME)?.value);
}

/**
 * Creates a new server-side session: a random 256-bit token is the raw
 * cookie value, but only SHA-256(token) is stored in MongoDB — a leaked
 * `sessions` collection (backup, misconfigured access, etc.) can't be
 * replayed as a working cookie, only the hash of something you'd still need
 * to already possess. Route Handler only (writes the response cookie).
 *
 * Replaces the session this browser already had, if any. Its cookie is about
 * to be overwritten, so sign-out could never delete that row and its token
 * would stay valid until it expired. Call this only once the user is
 * authenticated. Sessions on other devices are not affected.
 */
export async function createSession(userId: string): Promise<void> {
  const token = randomBytes(32).toString("hex");
  const expiresAt = new Date(Date.now() + SESSION_TTL_DAYS * 24 * 60 * 60 * 1000);

  const sessions = await getSessionsCollection();
  const cookieStore = await cookies();
  const previousToken = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  if (previousToken) await sessions.deleteOne({ _id: hashToken(previousToken) });

  await sessions.insertOne({ _id: hashToken(token), userId, expiresAt });

  cookieStore.set(SESSION_COOKIE_NAME, token, {
    httpOnly: true, // never readable from client-side JS
    secure: true, // only sent over HTTPS (and localhost, which browsers treat as secure)
    sameSite: "strict", // not sent on cross-site requests at all — our CSRF protection
    path: "/",
    maxAge: SESSION_TTL_DAYS * 24 * 60 * 60,
  });
}

/** Deletes the DB row (if any) and clears the cookie. Safe with no session. */
export async function destroySession(): Promise<void> {
  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE_NAME)?.value;

  if (token) {
    const sessions = await getSessionsCollection();
    await sessions.deleteOne({ _id: hashToken(token) });
  }

  cookieStore.delete(SESSION_COOKIE_NAME);
}
