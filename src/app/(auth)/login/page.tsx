"use client";

import { Suspense, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import Image from "next/image";
import Link from "next/link";
import EnvelopeSeal from "@/components/EnvelopeSeal";
import { deriveKeys } from "@/lib/crypto/kdf";
import { importPublicKeyRaw } from "@/lib/crypto/asymmetric";
import { setSession, unlockPrivateKey } from "@/lib/crypto/keystore";
import { decodeB64, encodeB64 } from "@/lib/auth/browserBinary";
import { sanitizeReturnTo } from "@/lib/auth/returnTo";

const LOGO_SRC = "/icon-512.png"; // file in /public

const inputClass =
  "mb-6 w-full rounded-md border border-border bg-surface px-4 py-3 text-text " +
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

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const isUnlock = searchParams.get("reason") === "unlock";
  const returnTo = sanitizeReturnTo(searchParams.get("returnTo"));

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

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
        const body = (await loginResponse.json().catch(() => ({}))) as { error?: string };
        setError(body.error ?? "Invalid email or password.");
        setIsSubmitting(false);
        return;
      }

      const data = (await loginResponse.json()) as LoginResponse;

      const encPublicKey = await importPublicKeyRaw(decodeB64(data.encPublicKey), "X25519");
      const signPublicKey = await importPublicKeyRaw(decodeB64(data.signPublicKey), "Ed25519");

      const context = { userId: data.userId, type: "encPrivateKey" };
      const encPrivateKey = await unlockPrivateKey(
        {
          iv: decodeB64(data.encPrivateKey.iv),
          ct: decodeB64(data.encPrivateKey.ct),
        },
        kek,
        context,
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

      setSession({
        userId: data.userId,
        encPrivateKey,
        signPrivateKey,
        encPublicKey,
        signPublicKey,
      });

      router.push(returnTo);
    } catch {
      // Covers a tampered/corrupted locked key (unlockPrivateKey throws) the
      // same way as a plain wrong-password case — same generic message,
      // same as CLAUDE.md's rule for the server side of this flow.
      setError("Invalid email or password.");
      setIsSubmitting(false);
    }
  }

  return (
    <div className="grid min-h-screen md:grid-cols-2">
      {/* Left: brand panel — matches design/1 Login@2x.png's split screen */}
      <div className="flex min-h-screen flex-col">
        <div className="flex flex-[3] flex-col bg-accent px-10 sm:px-16">
          <Image
            src={LOGO_SRC}
            alt="Secure Cloud Storage logo"
            width={80}
            height={80}
            priority
            className="h-auto w-16 sm:w-20"
          />
          <h1 className="mt-12 text-4xl font-black leading-[1.05] tracking-tight text-white sm:text-5xl">
            Secure Cloud
            <br />
            Storage
          </h1>
        </div>

        <div className="relative flex-[2] overflow-hidden">
          <EnvelopeSeal className="absolute inset-0 h-full w-full" />
        </div>
      </div>

      {/* Right: sign-in form */}
      <div className="flex items-center justify-center bg-bg px-10 py-14 sm:px-16">
        <form onSubmit={handleSubmit} className="w-full max-w-md">
          <h2 className="mb-2 text-3xl font-black tracking-tight text-text">
            {isUnlock ? "Enter your password to unlock your files" : "Sign in"}
          </h2>
          {isUnlock && (
            <p className="mb-6 text-sm text-text-muted">
              You&apos;re still signed in, but your keys aren&apos;t in memory after a refresh.
            </p>
          )}
          {!isUnlock && <div className="mb-6" />}

          <label htmlFor="email" className="mb-2 block text-sm font-bold text-text">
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
            className={inputClass}
          />

          <label htmlFor="password" className="mb-2 block text-sm font-bold text-text">
            Password
          </label>
          <input
            id="password"
            name="password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={inputClass}
          />

          {error && (
            <p role="alert" className="mb-6 text-sm font-bold text-blocked">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={isSubmitting}
            className="mb-4 w-full rounded-md bg-accent py-3 font-bold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isSubmitting ? "Signing in…" : "Sign in"}
          </button>

          {/* Recovery key is future work per CLAUDE.md — button shown but
              disabled, with a native-title "Coming soon" tooltip. */}
          <button
            type="button"
            disabled
            title="Coming soon"
            className="mb-6 w-full cursor-not-allowed rounded-md border border-border bg-surface py-3 font-bold text-text"
          >
            Use my recovery key
          </button>

          <p className="text-center text-sm text-text-muted">
            Don&apos;t have an account?{" "}
            <Link href="/register" className="font-bold text-accent hover:underline">
              Register
            </Link>
          </p>
        </form>
      </div>
    </div>
  );
}
