"use client";

import { useEffect, useRef, useState } from "react";
import FingerprintCheck from "@/components/FingerprintCheck";
import { decodeB64 } from "@/lib/auth/browserBinary";
import { contactStatus, pinContact, type Contact } from "@/lib/crypto/contacts";
import { fingerprint } from "@/lib/crypto/fingerprint";

interface VerifySignerDialogProps {
  /**
   * The file's owner, with both public keys as base64. Pass the keys that came
   * with the file: these are the ones that check its signature, so these are the
   * ones that have to be compared.
   */
  owner: { userId: string; email: string; encPublicKey: string; signPublicKey: string };
  /** Called after the owner is pinned. Check the file again; it isn't verified yet. */
  onVerified: () => void;
  onClose: () => void;
}

/** Render it only while it should be open: it opens itself on mount. */
export default function VerifySignerDialog({ owner, onVerified, onClose }: VerifySignerDialogProps) {
  const { userId, email, encPublicKey, signPublicKey } = owner;
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [contact, setContact] = useState<Contact | null>(null);
  const [isMatchConfirmed, setIsMatchConfirmed] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);

  useEffect(() => {
    let isCurrent = true;
    async function load() {
      let loaded: Contact | null = null;
      let problem: string | null = null;
      try {
        const encRaw = decodeB64(encPublicKey);
        const signRaw = decodeB64(signPublicKey);
        const status = await contactStatus({ userId, encPublicKey: encRaw, signPublicKey: signRaw });
        if (status === "changed") problem = "This contact's key has changed. Don't trust this file.";
        else loaded = { userId, email, fingerprint: await fingerprint(encRaw, signRaw) };
      } catch {
        problem = "Couldn't read this signer's keys.";
      }
      if (!isCurrent) return;
      // Set together, so a tick can never carry over to a different signer.
      setContact(loaded);
      setIsMatchConfirmed(false);
      setError(problem);
    }
    void load();
    return () => {
      isCurrent = false;
    };
  }, [userId, email, encPublicKey, signPublicKey]);

  function handleTrust() {
    if (!contact || !isMatchConfirmed) return;
    try {
      pinContact(contact);
    } catch {
      setError("Couldn't save this contact, so the signer isn't trusted yet.");
      return;
    }
    onVerified();
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="verify-signer-title"
      onCancel={(e) => {
        // Escape: let the parent unmount us, so its state stays in charge.
        e.preventDefault();
        onClose();
      }}
      className="m-auto w-[calc(100%-2rem)] max-w-lg rounded-lg border-2 border-border bg-bg p-6 text-text backdrop:bg-black/60 sm:p-8"
    >
      <h2 id="verify-signer-title" className="mb-3 text-3xl font-black tracking-tight">
        Verify signer
      </h2>
      {contact && (
        <>
          <p className="text-sm text-text-muted">
            You haven&apos;t compared this person&apos;s fingerprint in this browser, so we can&apos;t
            tell yet whether the file is really from them.
          </p>
          <FingerprintCheck
            email={contact.email}
            fingerprint={contact.fingerprint}
            mismatchAdvice="don't trust this file"
            isConfirmed={isMatchConfirmed}
            onConfirmedChange={setIsMatchConfirmed}
          />
        </>
      )}

      {error && (
        <p role="alert" className="mt-4 text-sm font-bold text-blocked">
          {error}
        </p>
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
          disabled={!contact || !isMatchConfirmed}
          onClick={handleTrust}
          className="h-12 rounded-lg bg-accent px-6 font-bold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
        >
          Trust this signer
        </button>
      </div>
    </dialog>
  );
}
