"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Image from "next/image";
import Link from "next/link";
import EnvelopeSeal from "@/components/EnvelopeSeal";
import { deriveKeys, generateSalt } from "@/lib/crypto/kdf";
import { generateUserKeyPairs } from "@/lib/crypto/asymmetric";
import { lockPrivateKey, reimportAsNonExtractable, setSession } from "@/lib/crypto/keystore";
import { encodeB64 } from "@/lib/auth/browserBinary";

const LOGO_SRC = "/icon-512.png"; // file in /public
const MIN_PASSWORD_LENGTH = 12;

// Owned by Zee (CLAUDE.md: register/login/logout -> app/(auth)/, app/api/auth/).
export default function RegisterPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const inputClass =
    "mb-6 w-full rounded-md border border-border bg-surface px-4 py-3 text-text " +
    "placeholder:text-text-muted focus:outline-none focus:ring-2 focus:ring-accent";

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);

    // The server never receives the raw password at all (zero-knowledge),
    // so this length check can only ever happen client-side.
    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(`Password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
      return;
    }

    setIsSubmitting(true);
    try {
      // CLAUDE.md's private-key AAD needs a userId, but the server doesn't
      // assign one until after these keys are already locked — so the
      // client generates a stable id up front and the server adopts it as
      // the new user's _id.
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

      const lockedEncPrivateKey = await lockPrivateKey(encKeyPair.privateKey, kek, {
        userId,
        type: "encPrivateKey",
      });
      const lockedSignPrivateKey = await lockPrivateKey(signKeyPair.privateKey, kek, {
        userId,
        type: "signPrivateKey",
      });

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
        const body = (await response.json().catch(() => ({}))) as { error?: string };
        setError(body.error ?? "Registration failed. Please try again.");
        setIsSubmitting(false);
        return;
      }

      // The server already created a session (auto-login). The keys used
      // above to lock encPrivateKey/signPrivateKey are extractable (that's
      // what locking needed) — the in-memory session should hold
      // non-extractable copies instead, same as every other session key.
      const encPrivateKey = await reimportAsNonExtractable(encKeyPair.privateKey, "X25519", [
        "deriveBits",
      ]);
      const signPrivateKey = await reimportAsNonExtractable(signKeyPair.privateKey, "Ed25519", [
        "sign",
      ]);

      setSession({
        userId,
        encPrivateKey,
        signPrivateKey,
        encPublicKey: encKeyPair.publicKey,
        signPublicKey: signKeyPair.publicKey,
      });

      router.push("/files");
    } catch {
      setError("Registration failed. Please try again.");
      setIsSubmitting(false);
    }
  }

  return (
    <div className="grid min-h-screen md:grid-cols-2">
      {/* Left: brand panel — same as login */}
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

      {/* Right: registration form */}
      <div className="flex items-center justify-center bg-bg px-10 py-14 sm:px-16">
        <form onSubmit={handleSubmit} className="w-full max-w-md">
          <h2 className="mb-8 text-3xl font-black tracking-tight text-text">Create account</h2>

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
            autoComplete="new-password"
            minLength={MIN_PASSWORD_LENGTH}
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={inputClass}
          />
          <p className="-mt-4 mb-6 text-sm text-text-muted">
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
            className="mb-4 w-full rounded-md bg-accent py-3 font-bold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isSubmitting ? "Creating your account…" : "Create account"}
          </button>

          <p className="text-center text-sm text-text-muted">
            Already have an account?{" "}
            <Link href="/login" className="font-bold text-accent hover:underline">
              Sign in
            </Link>
          </p>
        </form>
      </div>
    </div>
  );
}
