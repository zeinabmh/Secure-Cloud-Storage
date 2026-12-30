"use client";

import { useEffect, useState } from "react";
import { caEnabled } from "@/lib/crypto/certificate";
import { loadMyCertificate, type MyCertificateStatus } from "./certify";

/** The signed-in user's certificate. Loads nothing if the CA is off. */
export function useMyCertificate() {
  const [status, setStatus] = useState<MyCertificateStatus | null>(null);
  const [hasFailed, setHasFailed] = useState(false);

  useEffect(() => {
    if (!caEnabled()) return;
    let isCurrent = true;
    loadMyCertificate().then(
      (loaded) => {
        if (isCurrent) setStatus(loaded);
      },
      () => {
        if (isCurrent) setHasFailed(true);
      },
    );
    // Also runs when Next.js hides the page, so another account that signs in
    // later doesn't see this one's email.
    return () => {
      isCurrent = false;
      setStatus(null);
      setHasFailed(false);
    };
  }, []);

  return { status, setStatus, hasFailed };
}
