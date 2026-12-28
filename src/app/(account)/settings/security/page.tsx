"use client";

import { useEffect, useState } from "react";
import AuthBrandPanel from "@/components/AuthBrandPanel";
import Fingerprint from "@/components/Fingerprint";
import { exportPublicKeyRaw } from "@/lib/crypto/asymmetric";
import { fingerprint } from "@/lib/crypto/fingerprint";
import { getSession } from "@/lib/crypto/keystore";
import { useRequireUnlockedSession } from "@/lib/auth/useRequireUnlockedSession";

// Uses the in-memory keys, which login checked against the private keys. Keys
// fetched fresh from the server here would only show what the server claims.
async function getMyFingerprint(): Promise<string> {
  const { encPublicKey, signPublicKey } = getSession();
  return fingerprint(
    await exportPublicKeyRaw(encPublicKey),
    await exportPublicKeyRaw(signPublicKey),
  );
}

export default function SecurityPage() {
  useRequireUnlockedSession();
  const [value, setValue] = useState<string | null>(null);

  useEffect(() => {
    getMyFingerprint().then(setValue, () => {
      // No unlocked session: the hook above is already redirecting to login.
    });
  }, []);

  return (
    <div className="grid min-h-screen md:grid-cols-2">
      <AuthBrandPanel />

      <div className="flex items-center justify-center bg-bg px-10 py-14 sm:px-16">
        <div className="w-full max-w-md">
          <h1 className="mb-8 text-4xl font-black tracking-tight text-text sm:text-5xl">
            Security
          </h1>

          <h2 className="mb-3 font-bold text-text">Your fingerprint</h2>
          {value ? <Fingerprint value={value} /> : <p className="text-text-muted">Loading…</p>}

          <p className="mt-6 text-sm text-text-muted">
            When someone shares a file with you, read this to them by phone or in person. If it
            matches what they see, they have your real keys and only you can open the file.
          </p>
          <p className="mt-3 text-sm text-text-muted">
            It isn&apos;t secret, and it stays the same when you change your password.
          </p>
        </div>
      </div>
    </div>
  );
}
