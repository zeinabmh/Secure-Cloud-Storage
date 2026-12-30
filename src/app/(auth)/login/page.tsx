"use client";

import { Suspense, useLayoutEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import Link from "next/link";
import AuthBrandPanel from "@/components/AuthBrandPanel";
import CertifyScreen from "@/components/CertifyScreen";
import PasswordInput from "@/components/PasswordInput";
import { deriveKeys } from "@/lib/crypto/kdf";
import { caEnabled } from "@/lib/crypto/certificate";
import { importPublicKeyRaw } from "@/lib/crypto/asymmetric";
import {
  assertKeyPairsMatch,
  setSession,
  unlockPrivateKey,
} from "@/lib/crypto/keystore";
import { decodeB64, encodeB64 } from "@/lib/auth/browserBinary";
import { loadMyCertificate } from "@/lib/auth/certify";
import { sanitizeReturnTo } from "@/lib/auth/returnTo";

const inputClass =
  "h-14 w-full rounded-lg border-2 border-border bg-surface px-4 text-text " +
  "placeholder:text-text-muted focus:outline-none focus:ring-2 focus:ring-accent";

interface LockedKeyPayload {
  iv: string;
  ct: string;
}

interface LoginResponse {
  userId: string;
  encPublicKey: string;
  signPublicKey: string;
  encPrivateKey: LockedKeyPayload;
  signPrivateKey: LockedKeyPayload;
}

// useSearchParams needs a Suspense boundary so the rest of the route can
// still prerender — see Next.js's useSearchParams docs.
export default function LoginPage() {
  return (
    <Suspense fallback={null}>
      <LoginForm />
    </Suspense>
  );
}

// A failed check doesn't keep people from their own files: the share dialog
// checks again and won't share without a certificate.
async function isUncertified(): Promise<boolean> {
  try {
    return (await loadMyCertificate()).certificate === null;
  } catch {
    return false;
  }
}

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const isUnlock = searchParams.get("reason") === "unlock";
  const returnTo = sanitizeReturnTo(searchParams.get("returnTo"));

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Signed in, but without a valid certificate while the CA is on.
  const [isCertifying, setIsCertifying] = useState(false);

  // Next.js hides this page instead of unmounting it (cacheComponents), so state
  // would outlive the visit. This cleanup runs when the page is hidden.
  useLayoutEffect(() => {
    return () => {
      setEmail("");
      setPassword("");
      setIsSubmitting(false);
      setError(null);
      setIsCertifying(false);
    };
  }, []);

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setIsSubmitting(true);

    try {
      const saltResponse = await fetch("/api/auth/salt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });
      if (!saltResponse.ok) {
        setError("Invalid email or password.");
        setIsSubmitting(false);
        return;
      }
      const { salt: saltB64 } = (await saltResponse.json()) as { salt: string };

      const { authKey, kek } = await deriveKeys(password, decodeB64(saltB64)); // ~1s: Argon2id

      const loginResponse = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, authKey: encodeB64(authKey) }),
      });

      if (!loginResponse.ok) {
        const body = (await loginResponse.json().catch(() => ({}))) as {
          error?: string;
        };
        setError(body.error ?? "Invalid email or password.");
        setIsSubmitting(false);
        return;
      }

      const data = (await loginResponse.json()) as LoginResponse;

      const encPublicKey = await importPublicKeyRaw(
        decodeB64(data.encPublicKey),
        "X25519",
      );
      const signPublicKey = await importPublicKeyRaw(
        decodeB64(data.signPublicKey),
        "Ed25519",
      );

      const encPrivateKey = await unlockPrivateKey(
        {
          iv: decodeB64(data.encPrivateKey.iv),
          ct: decodeB64(data.encPrivateKey.ct),
        },
        kek,
        { userId: data.userId, type: "encPrivateKey" },
        "X25519",
        ["deriveBits"],
      );
      const signPrivateKey = await unlockPrivateKey(
        {
          iv: decodeB64(data.signPrivateKey.iv),
          ct: decodeB64(data.signPrivateKey.ct),
        },
        kek,
        { userId: data.userId, type: "signPrivateKey" },
        "Ed25519",
        ["sign"],
      );

      const session = {
        userId: data.userId,
        encPrivateKey,
        signPrivateKey,
        encPublicKey,
        signPublicKey,
      };
      // The server could have sent public keys that aren't ours.
      await assertKeyPairsMatch(session);
      setSession(session);

      setPassword("");
      const needsCertificate = caEnabled() && (await isUncertified());
      setIsSubmitting(false);
      if (needsCertificate) setIsCertifying(true);
      else router.push(returnTo);
    } catch {
      // A tampered/corrupted locked key fails the same way as a wrong password:
      // same generic message, matching the server side of this flow.
      setError("Invalid email or password.");
      setIsSubmitting(false);
    }
  }

  if (isCertifying) {
    return (
      <CertifyScreen email={email.trim()} onCertified={() => router.push(returnTo)}>
        <button
          type="button"
          onClick={() => router.push(returnTo)}
          className="mt-6 w-full cursor-pointer text-center text-sm font-bold text-text hover:underline"
        >
          Continue without sharing
        </button>
        <p className="mt-2 text-center text-sm text-text-muted">
          You can open your own files, but you can&apos;t share until you have a certificate.
        </p>
      </CertifyScreen>
    );
  }

  return (
    <div className="grid min-h-screen md:grid-cols-2">
      <AuthBrandPanel />

      <div className="flex items-center justify-center bg-bg px-10 py-14 sm:px-16">
        <form onSubmit={handleSubmit} className="w-full max-w-md">
          <h1 className="mb-2 text-4xl font-black tracking-tight text-text sm:text-5xl">
            {isUnlock ? "Enter your password to unlock your files" : "Sign in"}
          </h1>
          {isUnlock ? (
            <p className="mb-6 text-sm text-text-muted">
              You&apos;re still signed in, but your keys aren&apos;t in memory
              after a refresh.
            </p>
          ) : (
            <div className="mb-6" />
          )}

          <label htmlFor="email" className="mb-3 block font-bold text-text">
            Email
          </label>
          <input
            id="email"
            name="email"
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className={`${inputClass} mb-8`}
          />

          <label htmlFor="password" className="mb-3 block font-bold text-text">
            Password
          </label>
          <PasswordInput
            id="password"
            name="password"
            autoComplete="current-password"
            value={password}
            onChange={setPassword}
            className={inputClass}
          />

          {error && (
            <p
              role="alert"
              className="mb-6 mt-6 text-sm font-bold text-blocked"
            >
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={isSubmitting}
            className="mt-8 h-14 w-full rounded-lg bg-accent text-lg font-bold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isSubmitting ? "Signing in…" : "Sign in"}
          </button>

          <p className="mt-10 text-center text-sm text-text-muted">
            Don&apos;t have an account?{" "}
            <Link
              href="/register"
              className="font-bold text-text hover:underline"
            >
              Register
            </Link>
          </p>
        </form>
      </div>
    </div>
  );
}
