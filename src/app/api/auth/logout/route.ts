import { NextResponse } from "next/server";
import { destroySession } from "@/lib/auth/session";

// Safe to call with no active session — destroySession() is a no-op on the
// DB side if there's no cookie, and still clears the cookie either way.
export async function POST() {
  await destroySession();
  return NextResponse.json({});
}
