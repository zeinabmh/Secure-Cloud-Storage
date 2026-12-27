"use client";

import Image from "next/image";
import EnvelopeSeal from "@/components/EnvelopeSeal";

const LOGO_SRC = "/logo.png"; // file in /public

// Owned by Zee (CLAUDE.md: register/login/logout -> app/(auth)/, app/api/auth/).
// This is Stage 0/1a UI only — no real auth wiring yet.
export default function LoginPage() {
  function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    // Stage 1b: Argon2id + HKDF -> authKey, then POST to /api/auth/login.
  }

  // Shared styling for both text inputs, pulled out so the two <input>
  // elements below can't drift out of sync.
  const inputClass =
    "mb-6 w-full rounded-md border border-border bg-surface px-4 py-3 text-text " +
    "placeholder:text-text-muted focus:outline-none focus:ring-2 focus:ring-accent";

  return (
    <div className="grid min-h-screen md:grid-cols-2">
      {/* Left: brand panel — matches design/1 Login@2x.png's split screen */}
      <div className="flex min-h-screen flex-col">
        {/* Top 3/5: solid accent-purple with the logo + wordmark */}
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

        {/* Bottom 2/5: envelope + wax seal illustration */}
        <div className="relative flex-[2] overflow-hidden">
          <EnvelopeSeal className="absolute inset-0 h-full w-full" />
        </div>
      </div>

      {/* Right: sign-in form */}
      <div className="flex items-center justify-center bg-bg px-10 py-14 sm:px-16">
        <form onSubmit={handleSubmit} className="w-full max-w-md">
          <h2 className="mb-8 text-3xl font-black tracking-tight text-text">Sign in</h2>

          <label htmlFor="email" className="mb-2 block text-sm font-bold text-text">
            Email
          </label>
          <input id="email" name="email" type="email" autoComplete="email" className={inputClass} />

          <label htmlFor="password" className="mb-2 block text-sm font-bold text-text">
            Password
          </label>
          <input
            id="password"
            name="password"
            type="password"
            autoComplete="current-password"
            className={inputClass}
          />

          <button
            type="submit"
            className="mb-4 w-full rounded-md bg-accent py-3 font-bold text-white transition-opacity hover:opacity-90"
          >
            Sign in
          </button>

          {/* Recovery key is future work per CLAUDE.md — button shown but
              disabled, with a native-title "Coming soon" tooltip. */}
          <button
            type="button"
            disabled
            title="Coming soon"
            className="w-full cursor-not-allowed rounded-md border border-border bg-surface py-3 font-bold text-text"
          >
            Use my recovery key
          </button>
        </form>
      </div>
    </div>
  );
}