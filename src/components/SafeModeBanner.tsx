"use client";

import { useSafeMode } from "@/lib/auth/useSafeMode";

/** Shown on every page while in safe mode. It can't be closed. */
export default function SafeModeBanner() {
  if (!useSafeMode()) return null;
  return (
    <div
      role="alert"
      className="sticky top-0 z-40 border-b-2 border-blocked bg-surface px-5 py-4 text-center text-sm font-bold text-blocked"
    >
      <span aria-hidden>⚠ </span>
      Security warning: the keys stored for your account don&apos;t match. The server may have been
      tampered with. Sharing and uploading are disabled.
    </div>
  );
}
