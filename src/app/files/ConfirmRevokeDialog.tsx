import { caEnabled } from "@/lib/crypto/certificate";
import ConfirmDialog from "./ConfirmDialog";

interface ConfirmRevokeDialogProps {
  /** Email of the person being removed. */
  label: string;
  /** Everyone else who would lose access. */
  alsoRemoved: string[];
  /** True only for the Revoke button. Escape and Cancel answer false. */
  onAnswer: (confirmed: boolean) => void;
}

/** Render it only while it should be open: it opens itself on mount. */
export default function ConfirmRevokeDialog({
  label,
  alsoRemoved,
  onAnswer,
}: ConfirmRevokeDialogProps) {
  return (
    <ConfirmDialog title="Revoke access" action="Revoke" onAnswer={onAnswer}>
      {alsoRemoved.length ? (
        <>
          <p>Remove access for {label}?</p>
          <div>
            <p>
              These people will also lose access because{" "}
              {caEnabled() ? "their key isn't certified" : "their key has changed"}:
            </p>
            <ul className="mt-2 max-h-48 list-disc overflow-y-auto pl-6">
              {alsoRemoved.map((other) => (
                <li key={other} className="break-all">
                  {other}
                </li>
              ))}
            </ul>
          </div>
          <p>Previous downloads will remain readable.</p>
        </>
      ) : (
        <p>Remove access for {label}? Previous downloads will remain readable.</p>
      )}
    </ConfirmDialog>
  );
}
