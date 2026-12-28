import { NextResponse, type NextRequest } from "next/server";
import { SESSION_COOKIE_NAME, validateSessionToken } from "@/lib/auth/session";

// Named "proxy", not "middleware" — Next.js 16 deprecated and renamed the
// middleware.ts file convention (see AGENTS.md's warning that this version
// has breaking changes from training data). Proxy defaults to the Node.js
// runtime in this version, which is specifically why this can call
// validateSessionToken() — a real, MongoDB-backed check — directly. The old
// Edge-only Middleware could only ever manage a cookie-presence guess.
//
// This is the FIRST line of defense, not the only one: per Next's own docs,
// a matcher change or route refactor can silently remove Proxy's coverage,
// so every protected API route/page should also call requireSession() (or
// validateSessionToken()) itself rather than trusting Proxy alone.
export async function proxy(request: NextRequest) {
  const token = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  const session = await validateSessionToken(token);

  if (!session) {
    const loginUrl = new URL("/login", request.url);
    loginUrl.searchParams.set("returnTo", request.nextUrl.pathname);
    return NextResponse.redirect(loginUrl);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/files", "/files/:path*", "/settings/:path*"],
};
