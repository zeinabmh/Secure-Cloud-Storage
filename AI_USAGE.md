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

## Stage 1 (Zee) — register, login, logout

**What AI helped with:** Built the rest of Stage 1 on top of the Stage 1a
crypto modules: register/login/logout pages and API routes, server-side
sessions (cookie + MongoDB), a fake-salt mechanism to avoid leaking which
emails are registered at login, rate limiting, and route protection. Before
designing the protection piece, checked this project's bundled Next.js docs
(per `AGENTS.md`'s warning about this version's breaking changes) and found
that `middleware.ts` is deprecated in Next 16 and renamed to `proxy.ts`,
and that Proxy now defaults to the Node.js runtime — which is why
`src/proxy.ts` can call a real, MongoDB-backed session check directly instead
of just a cookie-presence guess. Did not touch any file under Partner's
ownership (`lib/crypto/symmetric.ts`/`aad.ts`/`signature.ts`,
`app/api/files|chunks|revoke`, files UI, `tests/attacks/`).

**Files touched:**
- `src/lib/auth/db.ts`, `binary.ts`, `fakeSalt.ts`, `rateLimit.ts`,
  `returnTo.ts`, `session.ts` (all new, server-only except `binary.ts`/
  `fakeSalt.ts`/`returnTo.ts`, which are pure)
- `src/lib/auth/logout.ts`, `useRequireUnlockedSession.ts`,
  `browserBinary.ts` (new, client-safe helpers — for Partner's future files
  page to import)
- `src/app/api/auth/register/route.ts`, `salt/route.ts`, `login/route.ts`,
  `logout/route.ts` (new)
- `src/proxy.ts` (new)
- `src/app/(auth)/register/page.tsx` (new), `src/app/(auth)/login/page.tsx`
  (rewritten with the real two-step flow)
- `tests/auth/fakeSalt.test.ts`, `returnTo.test.ts`, `binary.test.ts` (new)
- `vitest.config.mts` (added a `@` path alias so Vitest resolves the same
  `@/lib/...` imports Next.js does)
- `.env.local.example` (recreated — see note below), `README.md` (small
  addition), this file

**Known limitations (worth discussing, not fully solved):**
- **Registration reveals which emails are registered.** The 409 "Email
  already registered" response is a real enumeration leak, independent of
  the salt endpoint's protection (that only covers login). Mitigation is
  rate-limiting the signal (20 duplicate-email responses per IP per 15 min)
  rather than hiding the message, since hiding it would be unusual UX for a
  completely normal "I already have an account" case.
- **The per-email login rate limit (5 failed attempts / 15 min) is itself a
  lockout vector**: anyone who knows a victim's email can lock them out of
  their own account just by failing their password 5 times. A second,
  per-IP limit (20/15 min) caps how cheaply that can be done from one
  source, but an attacker with multiple IPs still isn't fully stopped.
- **The "no such user" timing defense is best-effort, not perfect.** The
  login route always runs a `crypto.timingSafeEqual` comparison, even for a
  nonexistent email (against a fixed dummy hash), so the two code paths do
  roughly the same work — but a sufficiently precise timing attack (e.g. the
  DB lookup itself takes measurably different time for a hit vs. a miss)
  isn't ruled out. This narrows a timing side channel, it doesn't close it.
- **The per-IP rate-limit bucket is shared by everyone without a
  `x-forwarded-for` header** (e.g. local dev without a proxy in front) —
  fine for testing the mechanism, not meaningful IP-level isolation in that
  environment.

**What to verify:**
- `.env.local.example` had been deleted from this branch (and `README.md`
  reverted to the default `create-next-app` content) by earlier commits of
  yours — I recreated the env example with placeholders only and added a
  small environment-variables note to the README rather than reinstating my
  old Stage 0 rewrite, since the revert looked deliberate. Worth confirming
  that's what you wanted.
- Register auto-logs in (creates a session immediately) rather than
  requiring a separate login step afterward — confirmed with you during
  planning, but worth re-checking it matches what you want in practice.
- The private-key AAD's `userId` is a `crypto.randomUUID()` the client
  generates before the server has assigned anything, sent to the server as
  the new user's `_id` — also confirmed during planning, flagging again
  since it's a real (if minor) protocol detail to be able to explain.
- `src/proxy.ts` only protects `/files` right now (the only existing
  protected route) — Partner's future file API routes need their own
  `requireSession()` call too, per Next's own docs recommending against
  relying on Proxy alone.
- Manual end-to-end check still needed: register → land on `/files`
  (expected to 404/blank until Partner builds that page — only the
  session/cookie/proxy-redirect behavior is what's being verified); log out
  → `/files` redirects to `/login`; 6 failed logins for one email → rate
  limited; wrong-password and nonexistent-email both show the identical
  error text.

## Stage 4 (Zee) — password change

**What AI helped with:** Planned and built password change: re-locking both
private keys from their stored encrypted copies under a new KEK, the settings
page, the API routes, unit tests, and an end-to-end check with throwaway
accounts (deleted afterwards). No Partner files were touched.

**Files touched:**
- `src/lib/crypto/keystore.ts` (added `relockPrivateKey`), `tests/crypto/keystore.test.ts`
- `src/lib/auth/verifyAuthKey.ts` (new: rate-limited password re-check for signed-in users)
- `src/app/api/auth/change-password/route.ts`, `locked-keys/route.ts` (new),
  `salt/route.ts` (added `GET` for the signed-in user's own salt)
- `src/app/(account)/settings/password/page.tsx` (new)
- `src/proxy.ts` (also protects `/settings/...`), this file

**Security decisions to be able to explain:**
- **Re-lock the stored copies.** Session keys are non-extractable, so they
  can't be exported. `relockPrivateKey` decrypts the stored bytes and
  re-encrypts them at once with a fresh IV and the same AAD, never importing them.
- **The current password is checked again on the server** (`oldAuthKey`), so a
  stolen cookie can't change the password. `locked-keys` needs it too:
  otherwise a cookie thief could download the locked keys and guess the
  password offline. Both routes share one limit of 5 failures per 15 minutes.
- **The user update and session deletion are one MongoDB transaction**, so the
  password can't change while a thief's session survives. The update also
  matches on the old hash, so two simultaneous changes can't overwrite each other.
- **Public keys and wrapped file keys don't change**, because the key pairs don't.

**Known limitations:**
- Someone with an old database copy *and* the old password can still unlock
  the private keys, since the key pairs don't change. Fixing that needs new
  key pairs and re-wrapping every file key.
- A cookie thief can use up the 5 attempts and block password changes for 15
  minutes. Login uses a separate limit, so it isn't affected.
- A login with the old password that is in progress at the exact moment of the
  change could still create a session.
- The 12-character minimum is only checked in the browser, because the server
  never sees the password.

**What to verify:**
- The transaction needs a MongoDB replica set. Atlas is one, but a plain
  standalone local MongoDB is not, and the route would fail there.
- With two browsers signed in, change the password in one and check that the
  other is sent to login when it next loads a protected page.
- Once sharing and upload exist, check that files uploaded before a password
  change still open after it.

## Stage 3 prep (Zee) — fingerprints, re-wrapping, user lookup, share dialog

**What AI helped with:** Planned and built the parts of sharing that don't need
Partner's `files` collection, with unit tests and an end-to-end check in Chrome
using throwaway accounts (deleted afterwards). While planning, AI also found
that login never checked the user's own public keys, and fixed it. No Partner
files were touched. Nothing changes real file access yet.

**Files touched:**
- `src/lib/crypto/fingerprint.ts` (was a placeholder), `share.ts` (new)
- `src/lib/crypto/keystore.ts` (added `assertKeyPairsMatch`), `src/app/(auth)/login/page.tsx` (calls it)
- `src/lib/crypto/wrap.ts` (optional `extractable` option on `unwrapFileKey`, off by default)
- `src/app/api/users/lookup/route.ts` (new), `src/lib/auth/rateLimit.ts` (`recordEvent` now returns the count)
- `src/app/(account)/settings/security/page.tsx`, `src/components/ShareDialog.tsx`, `Fingerprint.tsx` (new)
- `tests/crypto/fingerprint.test.ts`, `share.test.ts` (new), `keystore.test.ts`, `wrap.test.ts`
- `CLAUDE.md` (`iv` in access entries, the new option, new files), this file

**Security decisions to be able to explain:**
- **The fingerprint covers both public keys.** Swapping the X25519 key would
  expose shared files; swapping the Ed25519 key would make forged signatures
  look valid. 128 bits is enough because an attacker must match one specific
  existing fingerprint (about 2^128 work).
- **Login checks that the public keys match the private keys.** They come from
  the server, so a malicious one could show Alice and Bob the same fake key:
  the fingerprints would match and the server could read the shared files.
- **The file key is extractable only inside `rewrapForRecipient`.** Wrapping
  needs the raw bytes. That key is never returned, and downloads still get a
  non-extractable one.
- **The recipient's ID, file ID and version are in the AAD**, so an entry can't
  be moved to another user, file or version.
- **The dialog hands over the exact keys that were compared.** Looking the user
  up again would let the server swap them after the comparison.

**Known limitations:**
- **Signed-in users can check whether an email has an account** through the
  lookup. The limit of 20 lookups per 15 minutes slows this down, but someone
  with several accounts gets several limits.
- The checkbox can't prove that people really compared, and confirmed
  fingerprints aren't remembered, so they compare again for each share.
- The server also delivers the app's JavaScript, so a server that sends
  malicious code could bypass all of this. This is true of any web app that
  encrypts in the browser.
- Only the recipient's keys are checked so far. The recipient checking the
  owner's signing key comes with the real sharing flow.

**What to verify:**
- **Tell Partner:** access entries must store `iv` next to `wrappedKey` and
  `ephPub`, and download code must not pass `extractable: true`.
- When connecting `ShareDialog`, use the keys passed to `onConfirm` and don't
  look the user up again.
- With two accounts, check that the fingerprint in the dialog is the same as
  the one on the other user's Settings > Security page.

## Stage 1b (Hanan) - AES-GCM and AAD
Codex helped implement and explain src/lib/crypto/symmetric.ts and
src/lib/crypto/aad.ts and write tests/crypto/symmetric.test.ts.
All 58 tests passed locally. Review the AAD order and final-chunk flag,
and verify during upload integration that each version gets a new key
and that the same key is wrapped for recipients. The subsequent signature entry covers signing.

## Hanan - feat(crypto): sign encrypted file versions and authenticate chunks
Codex helped with signature.ts and signature.test.ts. Verified Ed25519 signatures and rejection of altered metadata in Vitest.

What to verify: Compare the exact UTF-8 array order in signature.ts with the ordered chunk digests. Confirm changing the version or owner invalidates the signature.


## Hanan - feat(files): add responsive verification table
Codex helped with src/app/files/FileTable.tsx. Compared the five metadata columns and status colors with the supplied mockup. Check interaction in the integrated page.

What to verify: Use keyboard navigation and a narrow window. Confirm that unknown signers expose no filename and that a changed key disables download.


## Hanan - feat(files): connect encrypted upload, verification and download
Codex helped with the files page, lib/files and files and chunks handlers. Type-checked integration and confirmed anonymous GET returns 401. ShareDialog uses the confirmed recipient key via PATCH.

What to verify: In two profiles, check the fingerprint independently, compare downloaded bytes with the original and confirm a duplicate share shows a conflict.


## Hanan - feat(files): rotate keys and replace grants in a transaction
Codex helped with api/revoke, files route, files page and lib/files. Verified a failed rotation left version one intact and a successful rotation kept access for the other recipient in an isolated Atlas test.

What to verify: Repeat with three accounts and an interrupted rotation. Check that the old version survives a failed transaction and that only the retained reader can open the replacement.


## Hanan - test(files): cover tampering, rollback and multi-user rotation
Codex helped with tests/attacks/files.test.ts and integration.test.ts. Ran the 78 default tests and a separate Atlas test using disposable collections and a mocked session. The test uses synthetic data only.

What to verify: Review which tests mock HTTP or sessions. Run the opt-in Atlas test separately and confirm its temporary collections are removed.


## Hanan - docs(files): explain the design, validation and demonstration
Codex helped with the README and docs/file-protection.md using the observed test results. Review the draft before including it in the joint report.

What to verify: Compare all claims against the final branch, test logs, and the team's actual division of work.

## Stage 3 (Zee) — remembering verified contacts

**What AI helped with:** Reviewed the merged file code and found that a shared
file's signing key was simply trusted from the server, so "Verified" didn't
prove who signed it. Then planned and built Zee's half of the fix, with unit
tests and a check in Chrome using throwaway accounts (deleted afterwards). No
Partner files were touched. **The files page doesn't use this yet**, so the
problem stays open until Partner connects it.

**Files touched:**
- `src/lib/crypto/contacts.ts`, `src/components/VerifySignerDialog.tsx`, `FingerprintCheck.tsx` (new)
- `src/components/ShareDialog.tsx` (pins the recipient; refuses a changed key)
- `tests/crypto/contacts.test.ts` (new), `CLAUDE.md`, this file

**Security decisions to be able to explain:**
- **Pin per person, not per file.** A pin per file accepts any key for every
  new file, so a malicious server only has to create a new one.
- **Pin only after a comparison outside the app.** Saving the first key seen
  would trust the server at exactly the moment it matters.
- **Pins are in `localStorage`, not on the server.** They aren't secret (a
  fingerprint is a hash of public keys), and the server is who they protect
  against, so it must not be able to replace them.
- **A missing, damaged or unreadable pin means "unverified".** Losing data
  costs another comparison, never false trust.
- **A changed key can't be accepted.** Keys never change in this app, not even
  with the password, so a different key is always suspicious.
- **The compared email is stored too.** Otherwise the server could show a file
  from one pinned contact under another contact's email.

**Known limitations:**
- Pins stay in one browser. On a new device, or after clearing browser data,
  every contact must be compared again, and a key that changed in the meantime
  looks like a new contact.
- If the server invents a new user ID with Alice's email, it shows as
  unverified, not changed. Only a real comparison catches it.
- Contacts' emails stay in the browser after sign-out.
- Malicious code on the page, or someone using the computer, could edit pins.
  The server delivers that code.
- The checkbox can't prove that people really compared.

**What to verify:**
- After Partner connects it: a file from an unpinned owner shows "Signer not
  verified", and shows "Verified" only after comparing fingerprints.
- Changing a pinned owner's public key in the database shows the file as Blocked.

## Hanan - follow-up review of file security and performance

OpenAI Codex implemented the following revisions after Zee shared a review produced with Claude. The checks below distinguish automated results from work still requiring student verification.

| Area and files | Assistance and checks | What to verify before submission |
| --- | --- | --- |
| Signer identity, files page and client.ts | Connected Zee's contacts and dialog. Automated tests rejected unknown and substituted keys. | Compare fingerprints out of band, pin in one browser profile and verify another profile starts untrusted. |
| File list, signature.ts, store.ts and files API | Reused the canonical digest list for metadata checks. A mocked fetch test counted zero chunk requests for listing. | Inspect browser traffic during refresh, download and rotation. Check a file created before hash lists were stored. |
| Errors, file routes and client.ts | Separated service failures from integrity failures. Tests exercise 401, 409, 413, 429 and 503 and log redaction. | Disconnect the network, expire a session and repeat a share. Check that no service failure labels a file as tampered. |
| Revocation, client.ts and files page | Checked grant signatures and selected pinned email or an encryption key digest. A forged grant was rejected. | Confirm the removal prompt identifies the intended account even if the server label changes. |
| Limits, store.ts and chunks API | Added per-user rate checks, transactional quota checks, owner-scoped cleanup and TTL. Mock tests checked rejection and deletion scope. | Test concurrent tabs at the quota, TTL expiry and retry behavior on a reachable replica set. |
| tests/attacks | Added offline regression coverage and adapted the isolated integration test to pin the owner. | Compare real and mocked flows. Rerun the Atlas test after resolving TLS connectivity. |
| CLAUDE.md and docs/file-protection.md | Updated schema, sharing roles and limitations. | Check the schema against MongoDB and confirm contribution boundaries with Zee. |
| AI_USAGE.md | Expanded verification notes for prior entries. | Record actual student review and changes separately. Do not claim unperformed checks. |

The local suite passed 109 tests. The Atlas test is opt-in and its separate retry failed at TLS setup. TypeScript, ESLint and the production build passed. These results do not establish a successful live browser demonstration of the revisions.

## Review fixes (Zee) — form state and leftover sessions

**What AI helped with:** Claude tested the merged app in Chrome and found two
problems in Zee's files, then planned and fixed them with unit tests and a
second check in Chrome, using throwaway accounts (deleted afterwards). No
Partner files were touched.

**Files touched:**
- `src/app/(auth)/login/page.tsx`, `src/app/(auth)/register/page.tsx`,
  `src/app/(account)/settings/password/page.tsx`, `src/components/PasswordInput.tsx`
- `src/lib/auth/session.ts` (`createSession`)
- `tests/auth/session.test.ts`, `tests/auth/login-route.test.ts` (new), this file

**What was wrong:**
- **Passwords stayed in the page.** With `cacheComponents`, Next.js hides a page
  instead of removing it, so a typed password was still in a hidden field after
  sign-out. The sign-in button also stayed disabled until a reload.
- **Unlocking after a refresh left an extra session.** The new cookie replaced
  the old one, so sign-out could no longer delete the old session, which stayed
  valid for up to 7 days.

**Security decisions to be able to explain:**
- **Forms are cleared when the page is left**, not when it is shown again, so
  the password doesn't sit in memory in between. Login and register also clear
  it as soon as they succeed.
- **`createSession` deletes this browser's previous session.** Every way of
  signing in goes through it, so none can forget. It only runs after the
  password was checked, so a wrong password doesn't sign anyone out.
- **Sessions on other devices stay valid.** Only a password change ends those.

**Known limitations:**
- JavaScript can't force the browser to wipe a password from memory. Clearing
  it only removes it from the page and from React's current state.
- If the database fails between deleting the old session and saving the new
  one, the user has to sign in again.
- Sessions left behind before this fix stay valid until they expire (7 days).

**What to verify:**
- The form resets have no unit test, because they depend on Next.js hiding real
  pages. In Chrome: sign in, sign out and sign in again without reloading, and
  leave each form half filled and check that it is empty when you come back.
- Refresh `/files`, unlock, sign out, and check that this browser's session is
  gone from the `sessions` collection.

## Hanan - download verification and revoked-reader follow-up

Codex updated the Files page, FileTable and lib/files/client.ts to distinguish signed metadata from verified downloads and retain integrity warnings by user, file and version. It added a tampered-content case in tests/attacks/pinned-files.test.ts, exercised the GET route with mocked session and database in tests/attacks/revoked-reader.test.ts, and corrected the sharing endpoint in CLAUDE.md.

119 default tests passed. TypeScript and ESLint passed. The opt-in Atlas test was skipped. Manually verify the labels before and after download and confirm that a failed download remains blocked after a browser reload. Repeat the revoked-reader scenario with two real sessions.

## Trust on first use (Zee)

**What AI helped with:** Claude planned and wrote the switch from "compare
fingerprints before the first use" to trust on first use (TOFU), with unit
tests. Zee decided on TOFU, approved the plan, and added the email
normalization, the check before a revoke and the damaged-pin rule. This replaces
the "Pin only after a comparison" and "missing, damaged or unreadable pin means
unverified" decisions in "Stage 3 (Zee) — remembering verified contacts".

**Files touched (Zee):**
- `src/lib/crypto/contacts.ts`
- `src/components/ShareDialog.tsx`, `VerifySignerDialog.tsx`, `FingerprintCheck.tsx`
- `tests/crypto/contacts.test.ts`, `CLAUDE.md`, this file

**Partner's files touched (Zee approved; Partner should review):**
- `src/lib/files/client.ts`: passes the owner's email to `contactStatus`, and
  checks the remaining users before a revoke
- `src/app/api/files/route.ts`: also sends the owner each member's email and
  current public keys, which that check needs
- `src/app/files/page.tsx`, `FileTable.tsx`: contact label, optional "Compare
  fingerprint" button, no more "Signer not verified"
- `tests/attacks/pinned-files.test.ts`: the old rule replaced, revoke tests added
- `tests/attacks/file-routes.test.ts`: a reader who isn't the owner gets no member emails or keys

**Security decisions to be able to explain:**
- **Why TOFU:** usability. SSH, Signal and WhatsApp work this way too. A
  required comparison gets ticked without comparing, which protects nobody. TOFU
  protects every contact after the first use, with no effort.
- **Comparing stays optional and is recorded.** A pin is "first-use" or
  "verified", so the app never claims a check that didn't happen. A verified pin
  never goes back to first-use.
- **A changed key can't be accepted.** Signal allows it because people reinstall
  the app. Here keys never change, not even with the password.
- **A new user ID with a known email is "changed".** Otherwise the server could
  avoid the check by inventing a new user with Alice's email and its own keys.
- **A lookup must return the person who was typed.** If the returned user is
  pinned under another email, sharing is refused.
- **Emails are trimmed and lowercased** before they are pinned or compared, so
  "Alice@Example.com " can't pass as a different contact.
- **A revoke checks everyone who keeps access first.** If a key changed, it stops
  before uploading anything. The person with the changed key can still be removed.
- **If the browser can't save a pin, nobody new is trusted.** Without a saved
  pin, a later change would go unnoticed.

**Known limitations:**
- **A server that is malicious at the very first contact can hand out its own
  key.** Only comparing fingerprints reveals it. If users don't compare, they
  aren't protected against this.
- Every new browser, and clearing site data, is a first contact again.
- **A damaged pin blocks that contact for good. The only reset is clearing the
  site's data in the browser**, which also forgets every other pin, the rollback
  history and the remembered "Blocked" files.
- Looking someone up in the share dialog already pins them, even without sharing.
- Deleting an account in MongoDB and registering the same email again shows as
  "changed" in browsers that knew it. Use new emails in demos.
- (Fixed later, see "Revoking when others aren't certified".) If two people with
  access both have changed keys, neither can be removed,
  because each one blocks removing the other.

**What to verify:**
- Share without comparing, and open the file as the recipient. Both should say
  the contact is known, not verified. Then compare and check that it says
  "Verified contact", also after a reload.
- Change a pinned user's public key in MongoDB. Their files should be Blocked,
  and sharing with them and revoking someone else's access should be refused.
- Read `docs/file-protection.md`: it still describes the old rule (Partner's file).

## Hanan - TOFU documentation review

Codex reviewed the merged contact changes and revised docs/file-protection.md to describe first-use trust, optional verification, member privacy and revocation. The default suite passed 136 tests and skipped the opt-in Atlas test. Verify the two contact labels and the separate file status labels during the two-profile demonstration.

## Upload progress bar (Zee)

**What AI helped with:** Claude planned and wrote the progress bar and Cancel
button on `/files`, with unit tests and a check in Chrome using one throwaway
account (deleted afterwards). Zee approved the plan, including the edits to
Partner's files, and asked for the revoke test.

**New files:**
- `src/app/files/UploadProgress.tsx`: the bar, step text and Cancel button
- `tests/files/upload-progress.test.ts`: 7 tests

**Lines changed in Partner's files (Partner should review):**

`src/lib/files/client.ts`
- 150-151 (new): `Progress` and `OnProgress` types
- 153-154: `prepareVersion` takes an optional progress callback and `AbortSignal`
- 159 (moved up): `uploadId`
- 160-164 (new): `total`, and `checkActive`, which stops if the upload was
  cancelled or the session changed
- 165-171 (moved up): the `try` and the chunk loop. New in it: 166 and 170
  report progress, and 168 replaces the old session check
- 172-173 (new): checks again after the last chunk, then reports "Signing"
- 174-179 (same code, now after the loop): signed data, signature and grants
- 197: `upload` takes the same two optional arguments
- 199-200: remembers the total and passes the callback and signal on
- 202 (new): reports "Done" after the file is published

`src/app/files/page.tsx`
- 11, 14: imports
- 39-40 (new): progress state and the `AbortController`
- 97-104 (new): `uploadFile`, which runs the upload and clears the bar
- 123: calls `uploadFile` instead of `upload`
- 129-130: shows the bar instead of the status text during an upload

**Security decisions to be able to explain:**
- **No crypto changed.** Chunks, IVs, AAD and the signed data are built by the
  same code. Only the moment of signing moved, from before the upload to after
  it. The server still publishes nothing until it gets the signed file record.
- **The session is checked again before signing.** Signing now happens after a
  possibly long upload, so another account could have signed in meanwhile.
- **Revoke shares this code.** Its check of the remaining members' keys still
  runs before `prepareVersion`, so a changed key means no chunk is sent.
- **Cancel lets the current chunk finish, then cleans up.** If the request were
  cut off, the server could save that chunk after the cleanup ran.
- **Cancel stops working at "Signing"**, because the file is being published.

**Known limitations:**
- The whole file is encrypted before the first chunk is sent, so the bar mostly
  measures uploading.
- "Signing" also covers the server publishing the file. With a slow connection
  to Atlas this took about 25 seconds for 4 MB.
- If the cleanup request fails (offline, signed out), the staged chunks stay
  until they expire after about an hour. They are encrypted.
- Revoke uploads a new version too, but doesn't show the bar.

**What to verify:**
- Upload a file of a few MB: the bar moves per chunk, then "Signing", "Done".
  Download it and compare it with the original.
- Cancel halfway: "Upload cancelled." appears, the file isn't in the list, and
  `pendingChunks` has no chunks from you.

## Manage access modal (Zee)

**What AI helped with:** Claude planned and built a modal that replaces the row
of "Revoke" buttons on `/files`, and checked it in Chrome with three throwaway
accounts (deleted afterwards). Zee approved the plan. This is a UI change only:
`revoke()`, its TOFU key check, the API and the crypto are unchanged.

**New file:** `src/app/files/ManageAccessDialog.tsx`

**Lines changed in Partner's `src/app/files/page.tsx` (Partner should review):**
- 15: import
- 38 (new): which file's modal is open
- 89, 93 (new): `act` returns whether it succeeded
- 106-107 (new): finds that file in the current list
- 145: "Manage access" button instead of one "Revoke" button per person
- 160-162 (new): shows the modal and calls `revoke` as before

**To be able to explain:**
- **A second revoke uses the refreshed file.** Each revoke creates a new version,
  so the old one would be rejected.
- **A person leaves the list only after their revoke succeeded.**
- **Emails come from this browser's pins, not from the server.** Someone who
  isn't pinned in this browser shows as a key fingerprint, as before.

**What to verify:**
- Share a file with two people and revoke both without closing the modal.
- Change one person's public key in MongoDB, refresh and revoke the other one.
  The error should show in the modal and both should stay listed.

## Simulated certificate authority (Zee, branch `feat/simulated-ca`)

**What AI helped with:** Claude planned and wrote the CA app in `ca/`, the
certificate checks in the main app, their tests and the documentation. Zee
approved the plan. Claude tested it in Chrome with three throwaway accounts and
two throwaway databases, which were deleted afterwards.

**New files:** everything in `ca/`, `src/lib/crypto/certificate.ts`,
`src/lib/auth/certificate.ts` and `certify.ts`,
`src/app/api/users/certificate/route.ts`, `src/components/CertificateStep.tsx`
and `MyCertificate.tsx`, `tests/crypto/certificate.test.ts`,
`tests/auth/certificate-route.test.ts`. The files added later are listed under
"Closing the downgrade gap" below.

**Changed files:** `src/lib/crypto/contacts.ts`, `src/lib/auth/db.ts`, the lookup
route, `ShareDialog.tsx`, the register and security pages, `tsconfig.json`,
`eslint.config.mjs`, `.env.local.example`, `README.md`, `CLAUDE.md`

**Lines changed in Partner's files on this branch (Partner should review):**
- `src/app/api/files/route.ts`: 1 (import), 7 (also reads the certificate), 15 (returns
  the owner's), 21-22 (returns each member's)
- `src/lib/files/client.ts`: 2-3 (imports), 15 and 18 (types), 80-81 (passes it to
  `contactStatus`), 94-97 (won't open an uncertified signer's file), 227-270 (`revoke`,
  see "Revoking when others aren't certified" below)
- `src/app/api/revoke/route.ts`: 6-8, 12-16 (accepts a list of removed people)
- `src/app/files/FileTable.tsx`: 2 (import), 6 and 42 ("Not certified" status and
  message), 34 (label text, may wrap)
- `src/app/files/page.tsx`: 10 (import), 58 ("Not certified"), 112 (hides the Security
  link when the CA is off), 155-159 (revoke confirmation). Removed: `VerifySignerDialog`, its import and state, and the
  "Compare fingerprint" button
- `tests/attacks/pinned-files.test.ts`: 4, 42, 54-57, 93-94, 138-149, and
  `tests/attacks/integration.test.ts`: 7, 63-64 (pin with `contactStatus`, because
  `pinContact` is gone; the case for a compared contact was removed)

**New dependency:** `@aws-sdk/client-sesv2`, in `ca/` only.

**This is a simulated CA, and that limits its protection:**
- **It isn't independent.** Our team runs the CA, the main server and the page
  that contains the CA's public key. We could issue false certificates or change
  that key. A real CA is a separate organization that is audited.
- **It helps if only the main server or its database is malicious.** That server
  can't sign, so it can't make a certificate for a swapped key.
- **It can still hide the certificate.** The contact is then refused, not trusted.
  So it can stop people from sharing, but it can't make them use a swapped key.
- **It proves control of a mailbox, not identity.** Whoever can read the email
  can get a certificate. There is no revocation and no public log.

**To be able to explain:**
- **The browser contacts the CA directly.** If our server passed the request on,
  it could replace the keys before the CA saw them.
- **The CA signs the keys it stored when it sent the code,** so they can't be
  exchanged when the code is entered. The browser then checks that the certificate
  covers its own keys.
- **The stored code is an HMAC, not a hash.** There are only 100 million codes, so
  a plain hash from a leaked database could be guessed.
- **Constant-time comparison:** the response time doesn't show how much of the
  code was right.
- **A mismatch is refused, but a bad signature isn't.** Anyone can make a bad
  signature, so it counts as no certificate. A real certificate next to other
  keys means they were swapped.

**What to verify:**
- Sending through real Amazon SES. It has not been tested: the browser test read
  the codes from the terminal.
- The CA's Atlas project is separate and the main app's database user can't reach it.
- Register, enter the code, and look that person up from another account.
- Change their public key in a test database: the lookup is refused.
- Unset the two `NEXT_PUBLIC_CA_` variables and rebuild: the app works like `main`.

### Closing the downgrade gap

**What AI helped with:** Claude's browser test showed that swapping a key and also
removing the certificate was allowed, with only a label. Zee decided the new
rules. Claude wrote the code, tests and documentation. This part has automated
tests, but it has not been tried in a browser yet.

**New files:** `src/components/CertifyScreen.tsx`, `src/lib/auth/useMyCertificate.ts`,
`tests/crypto/certified-files.test.ts`

**Changed files:** `src/lib/crypto/contacts.ts`, `src/lib/auth/certify.ts`, the
register and login pages, `CertificateStep.tsx`, `MyCertificate.tsx`,
`ShareDialog.tsx`, `tests/crypto/certificate.test.ts`, `README.md`, `CLAUDE.md`, and
the Partner's lines listed above

**To be able to explain:**
- **This was a downgrade attack.** The attacker didn't break the certificate. They
  removed it, so the app used the weaker check. Now there is no weaker check to
  fall back to while the CA is on.
- **"Not certified" and "changed" are different.** The first means we never had
  proof. The second means we had proof and it disappeared, which looks like an
  attack.
- **An expired certificate isn't an attack.** The CA really signed it for these
  keys, so the contact only has to renew it.
- **The memory is per browser.** In a new browser the same attack shows "Not
  certified" instead of "changed". Both are refused.
- **The browser requires the certificate, not the server.** Someone can change their
  own page to skip it, but others still see them as "Not certified".

**What to verify (CA on, test database):**
- Register: there is no way to skip the code. Close the page and sign in: you are
  asked again, and Share stays closed until you enter a code.
- Look up someone without a certificate: "This user is not certified", and Share stays disabled. Their files show the same message.
- Look up a certified contact, remove their certificate in the database, and look
  them up again: refused.

### Removing the manual fingerprint comparison

**What AI helped with:** Zee decided to remove it. Claude removed it, then updated
the tests and documentation. It has not been tried in a browser yet.

**Decision:** trust relies on the CA. With the CA on, a valid certificate is the only
way to accept a contact.

**Limitation:** the CA is simulated and run by the same team. Before, two people could
check each other's keys without trusting us. Now they can't, so if the CA is dishonest
or its signing key leaks, users have no way in the app to notice.

**Deleted:** `VerifySignerDialog.tsx`, `FingerprintCheck.tsx`, `Fingerprint.tsx`,
`src/lib/auth/myFingerprint.ts`, `pinContact`, their tests, and the fingerprint on the
Security page, on the code screen and in the CA's email

**Kept:** `src/lib/crypto/fingerprint.ts`. Pins store this value to notice a changed key.

**To be able to explain:**
- **The code screen doesn't need a fingerprint.** The browser itself checks that the
  certificate covers its own keys, and refuses it if not.
- **Earlier comparisons no longer count.** Those contacts need a certificate too, but
  their saved keys still protect against a swap.
- **With the CA off, a lie at the first contact can't be noticed.** That is the known
  weakness of trust on first use.

**What to verify:**
- No page mentions a fingerprint, with the CA on or off.
- With the CA off, sharing with a new contact works and shows "Known contact".

### Revoking when others aren't certified

**What AI helped with:** a revoke stopped if anyone who stayed had no trusted key, so
with two such people nobody could be removed. Zee decided that they should lose access
too, after a confirmation. Claude wrote the code and tests. It has not been tried in a
browser yet.

**New file:** `tests/files/revoke-route.test.ts`

**Changed files:** `src/app/files/ManageAccessDialog.tsx`,
`tests/crypto/certified-files.test.ts`, `tests/files/upload-progress.test.ts`,
`README.md`, `CLAUDE.md`, and the Partner's `src/lib/files/client.ts`,
`src/app/api/revoke/route.ts`, `src/app/files/page.tsx` and
`tests/attacks/pinned-files.test.ts`

**To be able to explain:**
- **A revoke makes a new file key,** and wrapping it for someone is sharing with them
  again. So it needs the same check as sharing.
- **Nothing is sent before the owner confirms.** Cancelling leaves the file as it was.
- **The request names everyone who is removed.** The server refuses it if someone is
  missing without being named, so a person added at the same moment can't be dropped
  by accident.
- **It works with the CA off too,** for people whose key has changed.
- **A malicious server could hide certificates** to make the owner remove people. They
  lose access, but no key goes to anyone untrusted. The owner can share again later.

**What to verify:**
- Share a file with three people, two without a certificate, and revoke the third. The
  confirmation lists the two. Cancel: nothing changes. Confirm: all three are gone.

### UI polish: revoke dialog, logo, labels

**What AI helped with:** Claude replaced the browser's revoke confirmation with an
in-app dialog, put the logo in the `/files` header, renamed "Signed by" to "Owned by"
and removed the expiry date from the certificate message. It was checked in Chrome on
a temporary page with in-memory keys and a fake API, not with real accounts.

**New file:** `src/app/files/ConfirmRevokeDialog.tsx`

**Changed files:** `src/app/files/ManageAccessDialog.tsx`,
`src/components/MyCertificate.tsx`, `tests/crypto/certified-files.test.ts`, `CLAUDE.md`

**Changed in the Partner's files:**
- `src/app/files/page.tsx`: the logo in the header (the favicon file, so both match)
- `src/app/files/FileTable.tsx`: the column title
- `src/lib/files/client.ts`: `revoke` now awaits `confirm`, and its type allows a Promise

**To be able to explain:**
- **Why `client.ts` had to change.** `window.confirm` answers at once, but a dialog
  answers later with a Promise. Without `await`, the Promise itself counts as "yes" and
  the revoke would run before the user answers. The checks and their order are the same.
- **Certificates still expire.** Only the date is no longer shown.

**What to verify:**
- With real accounts, revoke someone: Cancel and Escape change nothing, Revoke removes them.

### Safe mode when the account's keys don't match

**What AI helped with:** login used to fail with "Invalid email or password" if the
public keys from the server didn't match the private keys. Zee decided that it should
open a read-only safe mode instead. Claude wrote the code and tests. It has not been
tried in a browser yet.

**New files:** `src/lib/auth/openSession.ts` (the login's key handling, moved out of the
page so it can be tested), `src/lib/auth/useSafeMode.ts`,
`src/components/SafeModeBanner.tsx`, `tests/attacks/safe-mode.test.ts`

**Changed files:** `src/lib/crypto/keystore.ts` (`recoverPublicKey`, `safeMode`),
`src/app/(auth)/login/page.tsx`, `src/lib/auth/certify.ts`, `src/app/layout.tsx`, `CLAUDE.md`

**Changed in the Partner's files:**
- `src/lib/files/client.ts`: refuses upload, share, revoke and other people's files
- `src/app/files/page.tsx`: disables Upload, Share and Manage access

**To be able to explain:**
- **Why own files are still safe to open.** The private keys are protected by AES-GCM
  under the password, so the server can't swap them. A public key can be computed from
  its private key, so the server's copy isn't needed.
- **How it is computed.** Web Crypto only gives it through a JWK export, which needs an
  extractable copy of the private key for a moment. That copy never leaves the function
  and is only made when the check fails. The session's keys stay non-extractable.
- **Why other people's files are closed.** Their keys come from the same server. Merely
  listing such a file could pin a fake key, so safe mode stops before that.
- **The buttons aren't the protection.** `client.ts` refuses by itself.
- **It only detects a swap of the user's own keys at login.** A server that swaps them
  only when others look them up isn't noticed here. Pins and the CA cover that.

**What to verify:**
- In a test database, replace a user's `signPublicKey` with another user's and sign in.
  The banner shows on every page, own files download, the other buttons are disabled.
- Restore the key and sign in again: the banner is gone.

### Deleting files

**What AI helped with:** Claude wrote the Delete button, its confirmation, the server
route and the tests. The tests use a fake database. It has not been tried in a browser
or with the real MongoDB yet.

**New files:** `src/app/files/ConfirmDeleteDialog.tsx`, `src/app/files/ConfirmDialog.tsx`
(the shell of the revoke dialog, now shared by both), `tests/files/delete-route.test.ts`

**Changed files:** `src/app/files/ConfirmRevokeDialog.tsx` (uses the shared shell, looks
the same), `CLAUDE.md`

**Changed in the Partner's files:**
- `src/app/api/files/route.ts`: the new `DELETE` handler. The others are the same.
- `src/lib/files/client.ts`: the new `deleteFile`
- `src/app/files/page.tsx`: the Delete button and its dialog. Own files that can't be
  downloaded now show Delete instead of a dash.

**To be able to explain:**
- **The server decides who may delete.** The owner check is part of the delete query, so
  nothing can change between checking and deleting. The button is only a convenience.
- **One transaction:** either the file and all its chunks go, or nothing does.
- **403 for a file that doesn't exist too,** so the answer doesn't reveal which IDs exist.
- **Blocked files can be deleted** because deleting reads nothing from the file.
- **`uploadLocks` isn't touched.** It has one counter per account, not per file. Removing
  it could make an upload in another tab fail.
- **Deleting can't be proven.** Copies people downloaded stay readable, and a dishonest
  server could keep the ciphertext. Encryption still protects that copy from the server.

**What to verify:**
- Share a file, delete it as the owner, and refresh as the recipient: it's gone.
- Cancel and Escape delete nothing. A Blocked file says "this file" in the question.

### Contact labels and the code-attempt message

**What AI helped with:** Claude made the tests and documentation match the labels in
`contacts.ts` ("Verified" and "This user is not certified"), and added the CA's "Too many
attempts. Request a new code." message with tests. It has not been tried in a browser.

**Files:** `ca/src/app/api/verify/route.ts`, `ca/tests/routes.test.ts`,
`tests/crypto/certificate.test.ts`, `tests/crypto/certified-files.test.ts`, `CLAUDE.md`,
`README.md`

**To be able to explain:**
- **The limit of 5 attempts already existed.** Only the message is new. Before, a used-up
  code looked like a wrong one, so people could keep trying a code that couldn't work.
- **The message doesn't help guessing.** After five wrong guesses the right code gets the
  same answer. Unknown and expired requests still get the generic one.
- **"Verified" has two meanings on the files page.** Under "Owned by" the contact has a
  valid certificate. Under "Check" the downloaded content was checked.

**What to verify:**
- Enter a wrong code five times: the message appears. "Send a new code" then works.
