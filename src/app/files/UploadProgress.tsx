import { useState } from "react";
import type { Progress } from "@/lib/files/client";

function stepLabel({ step, done, total }: Progress) {
  if (step === "done") return "Done";
  if (step === "sign") return "Signing";
  return `Encrypting and uploading ${done} of ${total}`;
}

/** Upload bar. Render it only while there is progress to show. */
export default function UploadProgress({ progress, onCancel }: {
  progress: Progress;
  onCancel: () => void;
}) {
  const [isCancelling, setIsCancelling] = useState(false);
  const percent = Math.round((progress.done / progress.total) * 100);
  // The chunk being sent finishes first, so cancelling can take a moment.
  const label = isCancelling && progress.step === "upload" ? "Cancelling…" : stepLabel(progress);

  return (
    <div className="mb-6 flex items-center gap-4">
      <div className="min-w-0 flex-1">
        <div className="mb-2 flex justify-between gap-4 text-sm">
          <span role="status">{label}</span>
          <span className="tabular-nums text-text-muted">{percent}%</span>
        </div>
        <div
          role="progressbar"
          aria-label="Upload progress"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={percent}
          aria-valuetext={label}
          className="h-2 overflow-hidden rounded-full bg-surface"
        >
          <div
            className="h-full rounded-full bg-accent transition-[width] duration-300"
            style={{ width: `${percent}%` }}
          />
        </div>
      </div>
      <button
        type="button"
        // From signing onwards the file is being published, so it's too late.
        disabled={isCancelling || progress.step !== "upload"}
        onClick={() => {
          setIsCancelling(true);
          onCancel();
        }}
        className="cursor-pointer rounded-lg border border-border px-3 py-2 text-sm font-medium hover:bg-surface disabled:cursor-not-allowed disabled:opacity-50"
      >
        Cancel
      </button>
    </div>
  );
}
