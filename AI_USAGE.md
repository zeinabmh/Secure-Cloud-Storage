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

## Stage 1a (Zee) — kdf/asymmetric/keystore/wrap with unit tests

**What AI helped with:** Implemented Zee's four crypto modules
(`kdf.ts`, `asymmetric.ts`, `keystore.ts`, `wrap.ts`) and their Vitest unit
tests, replacing the Stage 0 placeholders. No UI, no API routes, no database
code — purely the crypto layer, run and tested directly under Node (verified
Node v22.16.0's native `crypto.subtle` supports `Ed25519`/`X25519` before
writing any code). `fingerprint.ts` is untouched (Stage 3). Also bumped
`@types/node` from `^20` to `^22` to resolve a peer-dependency conflict with
`vitest@5`, and fixed several `Uint8Array<ArrayBuffer>` type annotations
required by TypeScript 5.9's generic `Uint8Array` against WebCrypto's
`BufferSource` type — a type-level fix only, no behavior change.

**Files touched:**
- `src/lib/crypto/kdf.ts`, `asymmetric.ts`, `keystore.ts`, `wrap.ts` (full implementations)
- `tests/crypto/kdf.test.ts`, `keystore.test.ts`, `wrap.test.ts` (new)
- `vitest.config.mts` (new), `package.json` (added `vitest` devDependency, `hash-wasm` regular dependency, `test` script, `@types/node` bump)
- `CLAUDE.md` (interface section: added `myPublicKey` param to `unwrapFileKey`, noted `fileKey` must be `extractable: true`)

**What to verify — two deliberate design calls worth double-checking:**
- **HKDF salt reuse in `kdf.ts`**: both `authKey` and `kek` derive from the
  same 16-byte Argon2 salt (not a separate HKDF-specific salt). The `info`
  strings ("auth-v1" / "kek-v1") are what separate the two outputs. This
  wasn't pinned down in `CLAUDE.md`, so it's a judgment call — defensible,
  but worth being ready to explain in the Q&A.
- **`unwrapFileKey` gained a 4th parameter, `myPublicKey`**: the original
  pinned signature only took `myPrivateKey`, but Web Crypto can't derive a
  public key from a private X25519 `CryptoKey`, and the HKDF salt needs the
  recipient's public key bytes to match the wrap side. This is a real change
  to the interface documented in `CLAUDE.md` — **tell Partner before they
  write the download code that calls `unwrapFileKey`.**

Nothing here is wired into `app/(auth)/`, `app/api/auth/`, or MongoDB yet —
that's the next part of Stage 1 (register/login/logout), still Zee's, not
Partner's Stage 1b.
