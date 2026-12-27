# AI Usage Log

Declarations of AI assistance, added at the end of each build stage.

## Stage 0 (Zee) — project setup, design tokens, Mongo helper, login UI

**What AI helped with:** Scaffolding Stage 0 for Zee's half of the project:
design tokens as CSS variables, the Mongo connection helper, empty
placeholder files for Zee's crypto modules (no real logic), and the login
page UI matching `design/1 Login@2x.png` (including the inline envelope/seal
SVG). Did not touch the files page or Partner's crypto placeholders — those
are Partner's files per the ownership split in `CLAUDE.md`.

**Files touched:**
- `src/app/globals.css`, `src/app/layout.tsx` (design tokens, shared layout shell)
- `src/lib/db.ts` (Mongo connection helper, shared)
- `src/lib/crypto/kdf.ts`, `asymmetric.ts`, `keystore.ts`, `wrap.ts`, `fingerprint.ts` (empty placeholders)
- `src/components/EnvelopeSeal.tsx`, `src/app/(auth)/login/page.tsx`, `src/app/page.tsx`
- `package.json` (added `mongodb` dependency), `.env.local.example`
- `README.md` (rewritten), this file

**What to verify:**
- The Mongo helper (`src/lib/db.ts`) is untested and unused until Stage 2 —
  it will throw immediately on import if `MONGODB_URI` isn't set, which is
  intentional but worth confirming once it's actually wired into an API route.
- The login page is pure UI: the form `onSubmit` just calls
  `preventDefault()`, there's no real validation, hashing, or network call yet.
- The envelope/wax-seal SVG is a simplified approximation of the mockup, not
  a pixel-exact trace — worth a visual check against `design/1 Login@2x.png`.
- The crypto placeholder files contain only a one-line comment each — no
  function signatures have been decided yet, so they shouldn't constrain the
  Stage 1 implementation.
