"use client";

import { useLayoutEffect, useState } from "react";
import AuthBrandPanel from "@/components/AuthBrandPanel";
import PasswordInput from "@/components/PasswordInput";
import { deriveKeys, generateSalt } from "@/lib/crypto/kdf";
import { relockPrivateKey, type LockedKey } from "@/lib/crypto/keystore";
import { decodeB64, encodeB64 } from "@/lib/auth/browserBinary";

const MIN_PASSWORD_LENGTH = 12;
const GENERIC_ERROR = "Password change failed. Please try again.";

const inputClass =
  "h-14 w-full rounded-lg border-2 border-border bg-surface px-4 text-text " +
  "placeholder:text-text-muted focus:outline-none focus:ring-2 focus:ring-accent";

interface LockedKeyPayload {
  iv: string;
  ct: string;
}

interface LockedKeysResponse {
  userId: string;
  encPrivateKey: LockedKeyPayload;
  signPrivateKey: LockedKeyPayload;
}

const decodeLocked = (k: LockedKeyPayload): LockedKey => ({
  iv: decodeB64(k.iv),
  ct: decodeB64(k.ct),
});
const encodeLocked = (k: LockedKey): LockedKeyPayload => ({
  iv: encodeB64(k.iv),
  ct: encodeB64(k.ct),
});

const postJson = (url: string, body: unknown) =>
  fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

async function readError(response: Response): Promise<string> {
  if (response.status === 401) return "Your session has ended. Sign in again.";
  const body = (await response.json().catch(() => ({}))) as { error?: string };
  return body.error ?? GENERIC_ERROR;
}

/** Runs the whole change. Returns an error message, or null on success. */
async function changePassword(
  currentPassword: string,
  newPassword: string,
): Promise<string | null> {
  // no-store: a cached salt would be wrong after a previous password change.
  const saltResponse = await fetch("/api/auth/salt", { cache: "no-store" });
  if (!saltResponse.ok) return readError(saltResponse);
  const { salt } = (await saltResponse.json()) as { salt: string };

  const old = await deriveKeys(currentPassword, decodeB64(salt)); // ~1s: Argon2id
  const oldAuthKey = encodeB64(old.authKey);

  const keysResponse = await postJson("/api/auth/locked-keys", { authKey: oldAuthKey });
  if (!keysResponse.ok) return readError(keysResponse);
  const stored = (await keysResponse.json()) as LockedKeysResponse;

  // A new salt makes the new authKey and KEK unrelated to the old ones.
  const newSalt = generateSalt();
  const next = await deriveKeys(newPassword, newSalt); // ~1s: Argon2id

  // The session's keys are non-extractable, so re-lock the stored copies.
  // userId only feeds the AAD: a false value just makes decryption fail.
  const { userId } = stored;
  const newEncPrivateKey = await relockPrivateKey(
    decodeLocked(stored.encPrivateKey),
    old.kek,
    next.kek,
    { userId, type: "encPrivateKey" },
  );
  const newSignPrivateKey = await relockPrivateKey(
    decodeLocked(stored.signPrivateKey),
    old.kek,
    next.kek,
    { userId, type: "signPrivateKey" },
  );

  let response: Response | null = null;
  try {
    response = await postJson("/api/auth/change-password", {
      oldAuthKey,
      newSalt: encodeB64(newSalt),
      newAuthKey: encodeB64(next.authKey),
      newEncPrivateKey: encodeLocked(newEncPrivateKey),
      newSignPrivateKey: encodeLocked(newSignPrivateKey),
    });
  } catch {
    // No response: handled below together with server errors.
  }

  // In both cases the server may already have saved the change.
  if (!response || response.status >= 500) {
    return "We couldn't confirm the change. Try signing in with your new password first, then your old one.";
  }
  return response.ok ? null : readError(response);
}

export default function ChangePasswordPage() {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [isDone, setIsDone] = useState(false);

  // Next.js hides this page instead of unmounting it (cacheComponents), so state
  // would outlive the visit. This cleanup runs when the page is hidden.
  useLayoutEffect(() => {
    return () => {
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setIsSubmitting(false);
      setError(null);
      setIsDone(false);
    };
  }, []);

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setIsDone(false);

    // Client-side only: the server never sees a password, so it can't check these.
    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      setError(`New password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("The new passwords don't match.");
      return;
    }
    if (newPassword === currentPassword) {
      setError("Choose a new password that differs from your current one.");
      return;
    }

    setIsSubmitting(true);
    try {
      const failure = await changePassword(currentPassword, newPassword);
      if (failure) {
        setError(failure);
        return;
      }
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setIsDone(true);
    } catch {
      setError(GENERIC_ERROR);
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <div className="grid min-h-screen md:grid-cols-2">
      <AuthBrandPanel />

      <div className="flex items-center justify-center bg-bg px-10 py-14 sm:px-16">
        <form onSubmit={handleSubmit} className="w-full max-w-md">
          <h1 className="mb-8 text-4xl font-black tracking-tight text-text sm:text-5xl">
            Change password
          </h1>

          <label htmlFor="current-password" className="mb-3 block font-bold text-text">
            Current password
          </label>
          <PasswordInput
            id="current-password"
            name="current-password"
            autoComplete="current-password"
            value={currentPassword}
            onChange={setCurrentPassword}
            className={inputClass}
          />

          <label htmlFor="new-password" className="mb-3 mt-8 block font-bold text-text">
            New password
          </label>
          <PasswordInput
            id="new-password"
            name="new-password"
            autoComplete="new-password"
            minLength={MIN_PASSWORD_LENGTH}
            value={newPassword}
            onChange={setNewPassword}
            className={inputClass}
          />
          <p className="mt-3 text-sm text-text-muted">At least {MIN_PASSWORD_LENGTH} characters.</p>

          <label htmlFor="confirm-password" className="mb-3 mt-8 block font-bold text-text">
            Confirm new password
          </label>
          <PasswordInput
            id="confirm-password"
            name="confirm-password"
            autoComplete="new-password"
            value={confirmPassword}
            onChange={setConfirmPassword}
            className={inputClass}
          />

          {error && (
            <p role="alert" className="mt-6 text-sm font-bold text-blocked">
              {error}
            </p>
          )}
          {isDone && (
            <p role="status" className="mt-6 text-sm font-bold text-verified">
              Password changed. Other devices have been signed out.
            </p>
          )}

          <button
            type="submit"
            disabled={isSubmitting}
            className="mt-8 h-14 w-full rounded-lg bg-accent text-lg font-bold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isSubmitting ? "Changing password…" : "Change password"}
          </button>
        </form>
      </div>
    </div>
  );
}
