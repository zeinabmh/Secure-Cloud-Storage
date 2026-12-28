/** Shows a key fingerprint as two rows of four groups, the same everywhere so two people can compare. */
export default function Fingerprint({ value }: { value: string }) {
  const groups = value.split(" ");
  return (
    <p className="rounded-lg border-2 border-border bg-surface px-4 py-4 text-center font-mono text-lg font-bold leading-relaxed tracking-wider text-text sm:text-xl">
      {groups.slice(0, 4).join(" ")}
      <br />
      {groups.slice(4).join(" ")}
    </p>
  );
}
