import ConfirmDialog from "./ConfirmDialog";

interface ConfirmDeleteDialogProps {
  /** Null if the name couldn't be verified and decrypted. */
  name: string | null;
  onAnswer: (confirmed: boolean) => void;
}

/** Render it only while it should be open: it opens itself on mount. */
export default function ConfirmDeleteDialog({ name, onAnswer }: ConfirmDeleteDialogProps) {
  return (
    <ConfirmDialog title="Delete file" action="Delete" onAnswer={onAnswer}>
      <p>
        Delete {name === null ? "this file" : <bdi className="break-all font-bold">{name}</bdi>} for
        everyone it&apos;s shared with? This can&apos;t be undone.
      </p>
    </ConfirmDialog>
  );
}
