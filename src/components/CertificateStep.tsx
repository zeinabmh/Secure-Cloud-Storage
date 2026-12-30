"use client";

import { useState } from "react";
import { CertifyError, confirmCode, requestCode } from "@/lib/auth/certify";
import type { Certificate } from "@/lib/crypto/certificate";

interface CertificateStepProps {
  email: string;
  onCertified: (certificate: Certificate) => void;
}

/** Proves to the CA that the user reads this mailbox, and gets a certificate. */
export default function CertificateStep({ email, onCertified }: CertificateStepProps) {
  const [requestId, setRequestId] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [isBusy, setIsBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(work: () => Promise<void>) {
    setError(null);
    setIsBusy(true);
    try {
      await work();
    } catch (e) {
      setError(e instanceof CertifyError ? e.message : "Something went wrong. Please try again.");
    } finally {
      setIsBusy(false);
    }
  }

  const sendCode = () =>
    run(async () => {
      const id = await requestCode(email);
      setCode("");
      setRequestId(id);
    });

  function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!requestId) return;
    void run(async () => onCertified(await confirmCode(requestId, code, email)));
  }

  return (
    <div>
      {requestId ? (
        <form onSubmit={handleSubmit}>
          <p role="status" className="mb-6 break-words text-sm text-text-muted">
            We sent a code to {email}. It expires in 10 minutes. Don&apos;t share it with anyone.
          </p>
          <label htmlFor="certificate-code" className="mb-3 block font-bold text-text">
            Code
          </label>
          <input
            id="certificate-code"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{8}"
            title="8 digits"
            maxLength={8}
            required
            value={code}
            onChange={(e) => setCode(e.target.value)}
            className="h-14 w-full rounded-lg border-2 border-border bg-surface px-4 text-text focus:outline-none focus:ring-2 focus:ring-accent"
          />
          <button
            type="submit"
            disabled={isBusy}
            className="mt-6 h-14 w-full rounded-lg bg-accent text-lg font-bold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isBusy ? "Please wait…" : "Confirm"}
          </button>
          <button
            type="button"
            disabled={isBusy}
            onClick={() => void sendCode()}
            className="mt-4 h-12 w-full rounded-lg border-2 border-border bg-surface px-5 font-bold text-text disabled:cursor-not-allowed disabled:opacity-60"
          >
            Send a new code
          </button>
        </form>
      ) : (
        <>
          <p className="mb-6 break-words text-sm text-text-muted">
            Confirm that you can read email sent to {email}. You then get a certificate, which shows
            others that your keys belong to this address. You need it to share files.
          </p>
          <button
            type="button"
            disabled={isBusy}
            onClick={() => void sendCode()}
            className="h-14 w-full rounded-lg bg-accent text-lg font-bold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isBusy ? "Sending…" : "Send code"}
          </button>
        </>
      )}

      {error && (
        <p role="alert" className="mt-4 text-sm font-bold text-blocked">
          {error}
        </p>
      )}
    </div>
  );
}
