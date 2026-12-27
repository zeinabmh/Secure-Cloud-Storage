"use client";

import { useEffect } from "react";
import { usePathname, useRouter } from "next/navigation";
import { getSession } from "@/lib/crypto/keystore";

/**
 * For Partner's future files page (and any other page that needs unlocked
 * keys, not just a valid session cookie) to call on mount.
 *
 * The session cookie proves a request is authenticated, but the unlocked
 * private keys only ever live in memory (src/lib/crypto/keystore.ts) — a
 * page refresh clears them even though the cookie is still valid. This hook
 * detects that gap and sends the user back to /login to re-derive their
 * keys, with a reason + returnTo so the login page can show "Enter your
 * password to unlock your files" instead of the generic sign-in copy, and
 * come back to wherever they were.
 */
export function useRequireUnlockedSession(): void {
  const router = useRouter();
  const pathname = usePathname();

  useEffect(() => {
    try {
      getSession();
    } catch {
      const returnTo = encodeURIComponent(pathname);
      router.push(`/login?reason=unlock&returnTo=${returnTo}`);
    }
  }, [router, pathname]);
}
