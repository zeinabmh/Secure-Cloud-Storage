"use client";

import { useEffect, useRef, useState } from "react";

interface ManageAccessDialogProps {
  /** Everyone the file is shared with: user ID to email, without the owner. */
  people: Map<string, string>;
  busy: boolean;
  /** The page's status or error text. Shown once a revoke was started here. */
  message: string;
  /** Resolves to true if access was removed. */
  onRevoke: (userId: string) => Promise<boolean>;
  onClose: () => void;
}

/** Render it only while it should be open: it opens itself on mount. */
export default function ManageAccessDialog({
  people,
  busy,
  message,
  onRevoke,
  onClose,
}: ManageAccessDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  // A copy, because the page's list is empty for a moment while it refreshes.
  const [remaining, setRemaining] = useState(() => Array.from(people));
  const [hasStarted, setHasStarted] = useState(false);

  useEffect(() => {
    const dialog = dialogRef.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);

  async function handleRevoke(userId: string, label: string) {
    // Same question as before the modal existed.
    if (!window.confirm(`Remove access for ${label}? Previous downloads will remain readable.`)) {
      return;
    }
    setHasStarted(true);
    if (await onRevoke(userId)) {
      setRemaining((old) => old.filter(([id]) => id !== userId));
    }
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="manage-access-title"
      onCancel={(e) => {
        // Escape: let the parent unmount us, so its state stays in charge.
        e.preventDefault();
        if (!busy) onClose();
      }}
      className="m-auto w-[calc(100%-2rem)] max-w-lg rounded-lg border-2 border-border bg-bg p-6 text-text backdrop:bg-black/60 sm:p-8"
    >
      <h2 id="manage-access-title" className="mb-6 text-3xl font-black tracking-tight">
        Manage access
      </h2>

      {remaining.length ? (
        <ul className="divide-y divide-divider">
          {remaining.map(([userId, label]) => (
            <li key={userId} className="flex items-center justify-between gap-4 py-3">
              <span className="min-w-0 break-all">{label}</span>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRevoke(userId, label)}
                className="h-12 rounded-lg border-2 border-border bg-surface px-5 font-bold text-blocked disabled:cursor-not-allowed disabled:opacity-60"
              >
                Revoke
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-text-muted">Not shared with anyone yet.</p>
      )}

      <p role="status" className="mt-4 text-sm font-bold">
        {hasStarted && message}
      </p>

      <div className="mt-8 flex justify-end">
        <button
          type="button"
          disabled={busy}
          onClick={onClose}
          className="h-12 rounded-lg border-2 border-border bg-surface px-5 font-bold disabled:cursor-not-allowed disabled:opacity-60"
        >
          Close
        </button>
      </div>
    </dialog>
  );
}
