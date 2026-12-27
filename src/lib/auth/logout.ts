import { clearSession } from "@/lib/crypto/keystore";

interface RouterLike {
  push: (href: string) => void;
}

/**
 * Client-side logout: tells the server to drop the session, drops the
 * in-memory unlocked keys, and leaves the page. Kept separate from
 * src/lib/auth/session.ts (server-only — imports next/headers and mongodb,
 * which can't be bundled into client code) so any client component,
 * including Partner's future files page, can import this one safely.
 */
export async function logout(router: RouterLike): Promise<void> {
  try {
    await fetch("/api/auth/logout", { method: "POST" });
  } catch {
    // Swallowed: clearing local state and leaving the page matters more
    // than the server call succeeding — a failed logout request shouldn't
    // strand the user looking "logged in" with no way out.
  }
  clearSession();
  router.push("/login");
}
