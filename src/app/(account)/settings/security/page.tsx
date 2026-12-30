"use client";

import AuthBrandPanel from "@/components/AuthBrandPanel";
import MyCertificate from "@/components/MyCertificate";
import { caEnabled } from "@/lib/crypto/certificate";
import { useRequireUnlockedSession } from "@/lib/auth/useRequireUnlockedSession";

export default function SecurityPage() {
  useRequireUnlockedSession();

  return (
    <div className="grid min-h-screen md:grid-cols-2">
      <AuthBrandPanel />

      <div className="flex items-center justify-center bg-bg px-10 py-14 sm:px-16">
        <div className="w-full max-w-md">
          <h1 className="mb-8 text-4xl font-black tracking-tight text-text sm:text-5xl">
            Security
          </h1>

          {caEnabled() ? (
            <MyCertificate />
          ) : (
            <p className="text-text-muted">Certificates are turned off, so there is nothing to set up.</p>
          )}
        </div>
      </div>
    </div>
  );
}
