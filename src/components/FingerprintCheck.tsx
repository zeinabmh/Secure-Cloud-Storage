import Fingerprint from "@/components/Fingerprint";

interface FingerprintCheckProps {
  email: string;
  fingerprint: string;
  /** What not to do if the fingerprints differ, e.g. "don't share". */
  mismatchAdvice: string;
  /** Called when the user says the fingerprints match. */
  onMatch: () => void;
}

/** The optional comparison step, shared by every dialog that verifies a contact. */
export default function FingerprintCheck({
  email,
  fingerprint,
  mismatchAdvice,
  onMatch,
}: FingerprintCheckProps) {
  return (
    <div className="mt-6">
      <p className="mb-3 break-words font-bold">Fingerprint for {email}</p>
      <Fingerprint value={fingerprint} />
      <p className="mt-4 text-sm text-text-muted">
        Ask them to read their fingerprint from Settings and compare it. Do this by phone or in
        person, not through this app. If it doesn&apos;t match, {mismatchAdvice}.
      </p>
      <button
        type="button"
        onClick={onMatch}
        className="mt-4 h-12 w-full rounded-lg border-2 border-border bg-surface px-5 font-bold"
      >
        They match, mark as verified
      </button>
    </div>
  );
}
