import { redirect } from "next/navigation";

// This page never renders real UI, it only redirects — which trips Cache
// Components' "instant navigation" validation (it can't verify a segment
// that's always dropped from rendering). `instant = false` opts it out,
// since there's no actual content here to validate in the first place.
export const instant = false;

// The root route isn't owned by either team member in CLAUDE.md's ownership
// table, so it deliberately stays a one-line redirect rather than holding
// real page content. Login (owned by Zee) lives at /login.
export default function RootPage() {
  redirect("/login");
}
