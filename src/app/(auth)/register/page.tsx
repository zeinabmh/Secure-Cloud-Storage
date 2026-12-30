"use client";

import { useLayoutEffect, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import AuthBrandPanel from "@/components/AuthBrandPanel";
import CertifyScreen from "@/components/CertifyScreen";
import PasswordInput from "@/components/PasswordInput";
import { deriveKeys, generateSalt } from "@/lib/crypto/kdf";
import { caEnabled } from "@/lib/crypto/certificate";
import { generateUserKeyPairs } from "@/lib/crypto/asymmetric";
import {
  lockPrivateKey,
  reimportAsNonExtractable,
  setSession,
} from "@/lib/crypto/keystore";
import { encodeB64 } from "@/lib/auth/browserBinary";

const MIN_PASSWORD_LENGTH = 12;

const inputClass =
  "h-14 w-full rounded-lg border-2 border-border bg-surface px-4 text-text " +
  "placeholder:text-text-muted focus:outline-none focus:ring-2 focus:ring-accent";

export default function RegisterPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Registered and signed in. Only the certificate is left, and it can't be skipped.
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

    // The server never receives the raw password (zero-knowledge), so this check is client-side only.
    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(`Password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
      return;
    }

    setIsSubmitting(true);
    try {
      // The private-key AAD needs a userId before the server exists to assign one,
      // so the client generates it and the server adopts it as the user's _id.
      const userId = crypto.randomUUID();

      const salt = generateSalt();
      const { authKey, kek } = await deriveKeys(password, salt); // ~1s: Argon2id
      const { encKeyPair, signKeyPair } = await generateUserKeyPairs();

      const encPublicKeyRaw = new Uint8Array(
        await crypto.subtle.exportKey("raw", encKeyPair.publicKey),
      );
      const signPublicKeyRaw = new Uint8Array(
        await crypto.subtle.exportKey("raw", signKeyPair.publicKey),
      );

      const lockedEncPrivateKey = await lockPrivateKey(
        encKeyPair.privateKey,
        kek,
        {
          userId,
          type: "encPrivateKey",
        },
      );
      const lockedSignPrivateKey = await lockPrivateKey(
        signKeyPair.privateKey,
        kek,
        {
          userId,
          type: "signPrivateKey",
        },
      );

      const response = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          userId,
          email,
          salt: encodeB64(salt),
          authKey: encodeB64(authKey),
          encPublicKey: encodeB64(encPublicKeyRaw),
          signPublicKey: encodeB64(signPublicKeyRaw),
          encPrivateKey: {
            iv: encodeB64(lockedEncPrivateKey.iv),
            ct: encodeB64(lockedEncPrivateKey.ct),
          },
          signPrivateKey: {
            iv: encodeB64(lockedSignPrivateKey.iv),
            ct: encodeB64(lockedSignPrivateKey.ct),
          },
        }),
      });

      if (!response.ok) {
        const body = (await response.json().catch(() => ({}))) as {
          error?: string;
        };
        setError(body.error ?? "Registration failed. Please try again.");
        setIsSubmitting(false);
        return;
      }

      // The server already created a session (auto-login). Keep only non-extractable copies in memory.
      const encPrivateKey = await reimportAsNonExtractable(
        encKeyPair.privateKey,
        "X25519",
        ["deriveBits"],
      );
      const signPrivateKey = await reimportAsNonExtractable(
        signKeyPair.privateKey,
        "Ed25519",
        ["sign"],
      );

      setSession({
        userId,
        encPrivateKey,
        signPrivateKey,
        encPublicKey: encKeyPair.publicKey,
        signPublicKey: signKeyPair.publicKey,
      });

      setPassword("");
      setIsSubmitting(false);
      if (caEnabled()) setIsCertifying(true);
      else router.push("/files");
    } catch {
      setError("Registration failed. Please try again.");
      setIsSubmitting(false);
    }
  }

  if (isCertifying) {
    return <CertifyScreen email={email.trim()} onCertified={() => router.push("/files")} />;
  }

  return (
    <div className="grid min-h-screen md:grid-cols-2">
      <AuthBrandPanel />

      <div className="flex items-center justify-center bg-bg px-10 py-14 sm:px-16">
        <form onSubmit={handleSubmit} className="w-full max-w-md">
          <h1 className="mb-8 text-4xl font-black tracking-tight text-text sm:text-5xl">
            Create account
          </h1>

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
            autoComplete="new-password"
            minLength={MIN_PASSWORD_LENGTH}
            value={password}
            onChange={setPassword}
            className={inputClass}
          />
          <p className="mb-8 mt-3 text-sm text-text-muted">
            At least {MIN_PASSWORD_LENGTH} characters.
          </p>

          {error && (
            <p role="alert" className="mb-6 text-sm font-bold text-blocked">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={isSubmitting}
            className="h-14 w-full rounded-lg bg-accent text-lg font-bold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isSubmitting ? "Creating your account…" : "Create account"}
          </button>

          <p className="mt-10 text-center text-sm text-text-muted">
            Already have an account?{" "}
            <Link href="/login" className="font-bold text-text hover:underline">
              Sign in
            </Link>
          </p>
        </form>
      </div>
    </div>
  );
}
