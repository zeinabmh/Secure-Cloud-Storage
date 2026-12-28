"use client";

import { useEffect, useRef, useState } from "react";
import FingerprintCheck from "@/components/FingerprintCheck";
import { decodeB64 } from "@/lib/auth/browserBinary";
import { importPublicKeyRaw } from "@/lib/crypto/asymmetric";
import { contactStatus, pinContact } from "@/lib/crypto/contacts";
import { fingerprint } from "@/lib/crypto/fingerprint";
import { getSession } from "@/lib/crypto/keystore";

const LOOKUP_ERROR = "Lookup failed. Please try again.";

export interface ShareRecipient {
  userId: string;
  email: string;
  encPublicKey: CryptoKey;
  signPublicKey: CryptoKey;
}

interface ShareDialogProps {
  /**
   * Called once the user confirms the fingerprints match and the contact is
   * pinned. Use the keys passed here and don't look the user up again: these
   * are the keys that were compared, and a second lookup would let the server
   * swap them.
   */
  onConfirm: (recipient: ShareRecipient) => void;
  onClose: () => void;
}

interface FoundRecipient {
  recipient: ShareRecipient;
  fingerprint: string;
}

async function lookUpRecipient(email: string): Promise<FoundRecipient | { error: string }> {
  const response = await fetch("/api/users/lookup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => ({}))) as { error?: string };
    return { error: body.error ?? LOOKUP_ERROR };
  }

  const data = (await response.json()) as {
    userId: string;
    encPublicKey: string;
    signPublicKey: string;
  };
  if (data.userId === getSession().userId) return { error: "That's your own account." };

  // The fingerprint and the imported keys come from the same bytes, so what
  // the user compares is exactly what the file key gets wrapped for.
  const encRaw = decodeB64(data.encPublicKey);
  const signRaw = decodeB64(data.signPublicKey);
  const status = await contactStatus({
    userId: data.userId,
    encPublicKey: encRaw,
    signPublicKey: signRaw,
  });
  if (status === "changed") {
    return { error: "This contact's key has changed. Don't share." };
  }
  return {
    recipient: {
      userId: data.userId,
      email,
      encPublicKey: await importPublicKeyRaw(encRaw, "X25519"),
      signPublicKey: await importPublicKeyRaw(signRaw, "Ed25519"),
    },
    fingerprint: await fingerprint(encRaw, signRaw),
  };
}

/** Render it only while it should be open: it opens itself on mount. */
export default function ShareDialog({ onConfirm, onClose }: ShareDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [email, setEmail] = useState("");
  const [found, setFound] = useState<FoundRecipient | null>(null);
  const [isMatchConfirmed, setIsMatchConfirmed] = useState(false);
  const [isLookingUp, setIsLookingUp] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);

  // A confirmation must never carry over to a different recipient.
  function resetRecipient() {
    setFound(null);
    setIsMatchConfirmed(false);
    setError(null);
  }

  async function handleLookup(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    resetRecipient();
    setIsLookingUp(true);
    try {
      const result = await lookUpRecipient(email.trim());
      if ("error" in result) setError(result.error);
      else setFound(result);
    } catch {
      setError(LOOKUP_ERROR);
    } finally {
      setIsLookingUp(false);
    }
  }

  function handleConfirm() {
    if (!found || !isMatchConfirmed) return;
    const { userId, email: comparedEmail } = found.recipient;
    try {
      pinContact({ userId, email: comparedEmail, fingerprint: found.fingerprint });
    } catch {
      setError("Couldn't save this contact, so nothing was shared.");
      return;
    }
    onConfirm(found.recipient);
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="share-dialog-title"
      onCancel={(e) => {
        // Escape: let the parent unmount us, so its state stays in charge.
        e.preventDefault();
        onClose();
      }}
      className="m-auto w-[calc(100%-2rem)] max-w-lg rounded-lg border-2 border-border bg-bg p-6 text-text backdrop:bg-black/60 sm:p-8"
    >
      <h2 id="share-dialog-title" className="mb-6 text-3xl font-black tracking-tight">
        Share file
      </h2>

      <form onSubmit={handleLookup}>
        <label htmlFor="share-email" className="mb-3 block font-bold">
          Recipient&apos;s email
        </label>
        <div className="flex flex-col gap-3 sm:flex-row">
          <input
            id="share-email"
            type="email"
            required
            maxLength={254}
            autoComplete="off"
            value={email}
            // Locked during a lookup so the result always belongs to this email.
            disabled={isLookingUp}
            onChange={(e) => {
              setEmail(e.target.value);
              resetRecipient();
            }}
            className="h-12 min-w-0 flex-1 rounded-lg border-2 border-border bg-surface px-4 text-text focus:outline-none focus:ring-2 focus:ring-accent"
          />
          <button
            type="submit"
            disabled={isLookingUp}
            className="h-12 rounded-lg border-2 border-border bg-surface px-5 font-bold disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isLookingUp ? "Looking up…" : "Look up"}
          </button>
        </div>
      </form>

      {error && (
        <p role="alert" className="mt-4 text-sm font-bold text-blocked">
          {error}
        </p>
      )}

      {found && (
        <FingerprintCheck
          email={found.recipient.email}
          fingerprint={found.fingerprint}
          mismatchAdvice="don't share"
          isConfirmed={isMatchConfirmed}
          onConfirmedChange={setIsMatchConfirmed}
        />
      )}

      <div className="mt-8 flex justify-end gap-3">
        <button
          type="button"
          onClick={onClose}
          className="h-12 rounded-lg border-2 border-border bg-surface px-5 font-bold"
        >
          Cancel
        </button>
        <button
          type="button"
          disabled={!found || !isMatchConfirmed}
          onClick={handleConfirm}
          className="h-12 rounded-lg bg-accent px-6 font-bold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
        >
          Share
        </button>
      </div>
    </dialog>
  );
}
