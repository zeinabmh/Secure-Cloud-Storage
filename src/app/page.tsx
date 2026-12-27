import { redirect } from "next/navigation";

// The root route isn't owned by either team member in CLAUDE.md's ownership
// table, so it deliberately stays a one-line redirect rather than holding
// real page content. Login (owned by Zee) lives at /login.
export default function RootPage() {
  redirect("/login");
}
