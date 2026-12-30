import type { ReactNode } from "react";
import { contactLabel, NOT_CERTIFIED, type PinKind } from "@/lib/crypto/contacts";

export type Row = {
  id: string; name: string; owner: string; contact?: PinKind | null; size: number; changed: string;
  status: "Checking" | "Signature valid" | "Verified" | "Blocked" | "Not certified" | "Download to verify" | "Unavailable";
};

function sizeLabel(n: number) {
  if (n < 1024) return n + " B";
  return n < 1048576 ? Math.ceil(n / 1024) + " KB" : (n / 1048576).toFixed(1) + " MB";
}

export default function FileTable({ rows, actions }: {
  rows: Row[]; actions: (row: Row) => ReactNode;
}) {
  return <div className="overflow-x-auto">
    <table className="w-full min-w-[750px] text-left text-sm">
      <caption className="sr-only">Encrypted files and verification results</caption>
      <thead className="border-b-2 border-accent text-text-muted">
        <tr>{["Name","Signed by","Size","Changed","Check","Actions"].map(title =>
          <th className="py-4 pr-5 font-medium" key={title}>{title}</th>)}</tr>
      </thead>
      <tbody>{rows.map(row => <tr key={row.id} className="border-b border-divider hover:bg-surface">
        <th scope="row" className="py-6 pr-5">
          <span className="flex items-center gap-3">
            <svg width="19" height="22" className="shrink-0 text-verified" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden>
              <path d="M3 2h8l5 5v13H3z M11 2v5h5" />
            </svg>
            <bdi className="max-w-60 truncate" title={row.name}>{row.name}</bdi>
          </span>
        </th>
        <td className="max-w-48 truncate pr-4">{row.owner}
          {row.contact && <span className="block whitespace-normal text-xs text-text-muted">{contactLabel(row.contact)}</span>}
        </td>
        <td className="whitespace-nowrap pr-5">{sizeLabel(row.size)}</td>
        <td className="whitespace-nowrap pr-5">{new Date(row.changed).toLocaleDateString("en-US",{month:"short",day:"numeric"})}</td>
        <td className="pr-5 font-semibold whitespace-nowrap">
          {row.status === "Verified" ? <span title="File contents checked during download." className="text-verified">✓ Verified</span>
            : row.status === "Signature valid" ? <span className="text-verified" title="Download to check file contents.">Signature valid</span>
            : row.status === "Blocked" ? <span className="text-blocked">⚠ Blocked</span>
            : row.status === "Not certified" ? <span className="block w-48 whitespace-normal text-text-muted">{NOT_CERTIFIED}</span>
            : <span className="text-text-muted">{row.status}</span>}
        </td>
        <td>{actions(row)}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}
