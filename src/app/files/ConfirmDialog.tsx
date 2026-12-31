"use client";

import { useEffect, useId, useRef, type ReactNode } from "react";

interface ConfirmDialogProps {
  title: string;
  /** Text of the button that confirms. */
  action: string;
  children: ReactNode;
  /** True only for the action button. Escape and Cancel answer false. */
  onAnswer: (confirmed: boolean) => void;
}

/** Render it only while it should be open: it opens itself on mount. */
export default function ConfirmDialog({ title, action, children, onAnswer }: ConfirmDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const id = useId();

  useEffect(() => {
    const dialog = dialogRef.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={`${id}-title`}
      aria-describedby={`${id}-text`}
      onCancel={(e) => {
        // Escape: let the parent unmount us, so its state stays in charge.
        e.preventDefault();
        onAnswer(false);
      }}
      onClose={(e) => {
        // The browser can close a dialog without a cancel event. Ignore the late
        // event from our own cleanup, when the dialog is already open again.
        if (!e.currentTarget.open) onAnswer(false);
      }}
      className="m-auto w-[calc(100%-2rem)] max-w-lg rounded-lg border-2 border-border bg-bg p-6 text-text backdrop:bg-black/60 sm:p-8"
    >
      <h2 id={`${id}-title`} className="mb-6 text-3xl font-black tracking-tight">
        {title}
      </h2>

      <div id={`${id}-text`} className="space-y-4 break-words">
        {children}
      </div>

      <div className="mt-8 flex justify-end gap-3">
        {/* First, so it gets the initial focus and Enter doesn't confirm by accident. */}
        <button
          type="button"
          onClick={() => onAnswer(false)}
          className="h-12 rounded-lg border-2 border-border bg-surface px-5 font-bold"
        >
          Cancel
        </button>
        <button
          type="button"
          onClick={() => onAnswer(true)}
          className="h-12 rounded-lg bg-blocked px-6 font-bold text-bg transition-opacity hover:opacity-90"
        >
          {action}
        </button>
      </div>
    </dialog>
  );
}
