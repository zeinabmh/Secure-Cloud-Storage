import Fingerprint from "@/components/Fingerprint";

interface FingerprintCheckProps {
  email: string;
  fingerprint: string;
  /** What not to do if the fingerprints differ, e.g. "don't share". */
  mismatchAdvice: string;
  isConfirmed: boolean;
  onConfirmedChange: (isConfirmed: boolean) => void;
}

/** The comparison step, shared by every dialog that pins a contact. */
export default function FingerprintCheck({
  email,
  fingerprint,
  mismatchAdvice,
  isConfirmed,
  onConfirmedChange,
}: FingerprintCheckProps) {
  return (
    <div className="mt-6">
      <p className="mb-3 break-words font-bold">Fingerprint for {email}</p>
      <Fingerprint value={fingerprint} />
      <p className="mt-4 text-sm text-text-muted">
        Ask them to read their fingerprint from Settings and compare it. Do this by phone or in
        person, not through this app. If it doesn&apos;t match, {mismatchAdvice}.
      </p>
      <label className="mt-4 flex cursor-pointer items-center gap-3 font-bold">
        <input
          type="checkbox"
          checked={isConfirmed}
          onChange={(e) => onConfirmedChange(e.target.checked)}
          className="h-5 w-5 accent-accent"
        />
        The fingerprints match
      </label>
    </div>
  );
}
