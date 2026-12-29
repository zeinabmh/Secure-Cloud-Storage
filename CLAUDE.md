# Secure Cloud Storage (CENG625 project)

Zero-knowledge encrypted cloud storage web app for the CENG625 Cryptography course.
Files are encrypted in the browser before upload. The server stores only ciphertext,
wrapped keys and signatures, and must never see plaintext, passwords or usable keys.

## Stack

- Next.js (App Router, TypeScript), deployed on Vercel
- Tailwind CSS v4, with design tokens defined as CSS variables (see `src/app/globals.css`)
- Web Crypto API (`crypto.subtle`) for AES-GCM, HKDF, X25519, Ed25519, SHA-256
- `hash-wasm` for Argon2id (the only extra crypto dependency)
- MongoDB Atlas with the official `mongodb` driver (no Mongoose)
- Vitest for unit tests, Cypress for end-to-end tests
- Keep dependencies minimal. Ask before adding any package.

## Architecture

- All application code lives under `src/` (`src/app/`, `src/lib/`, `src/components/`).
- `src/lib/crypto/` holds all crypto, client side only:
  - `kdf.ts`: Argon2id (64 MiB, 3 passes, parallelism 1, 16-byte salt, 32-byte output) then HKDF-SHA-256 into `authKey` (info "auth-v1") and `kek` (info "kek-v1")
  - `symmetric.ts`: AES-256-GCM encrypt/decrypt with a fresh 12-byte IV per call and AAD
  - `asymmetric.ts`: X25519 and Ed25519 key generation
  - `keystore.ts`: locks private keys with the KEK (AES-GCM) and holds unlocked keys in memory for the session
  - `signature.ts`: Ed25519 sign and verify of the canonical file data
  - `fingerprint.ts`: SHA-256 public-key fingerprints for display
  - `contacts.ts`: pins each contact's keys in `localStorage` on first use, says whether they are "trusted" or "changed", and records whether the pin is "first-use" or "verified" (fingerprint compared)
  - `wrap.ts`: ECIES file-key wrapping: ephemeral X25519 key pair, ECDH, HKDF (info "file-key-wrap-v1", salt = ephemeral public key + recipient public key), AES-GCM
  - `share.ts`: re-wraps a file key for a recipient (unwrap with own keys, wrap with theirs)
  - `aad.ts`: one helper that builds AAD bytes, used by both encrypt and decrypt
- `src/app/api/` holds server routes: auth, users, files, chunks and revoke. Sharing uses `PATCH /api/files`. The server never decrypts files.
- Server checks login by comparing SHA-256(authKey) with the stored hash.

## Data model (MongoDB)

- `users`: email, salt, authKeyHash, encPublicKey, signPublicKey, encPrivateKey {iv, ct}, signPrivateKey {iv, ct}
- `files`: _id (fileId), ownerId, version, size in bytes, totalChunks, createdAt, changedAt, encName {iv, ct}, signature, hashes (ordered binary SHA-256 digests of each IV and tagged ciphertext), access [{userId, wrappedKey, iv, ephPub, encPublicKey, proof}]. The owner signs ["grant-v1", fileId, version, userId, base64(encPublicKey)] as UTF-8 JSON with Ed25519. Verify each grant before displaying revoke choices or rotating the key.
- `pendingChunks`: ownerId, uploadId, fileId, version, index, iv, ct, expiresAt. Unique by owner, upload and index. DELETE cleans up only the caller's upload. TTL removes abandoned chunks after one hour.
- `uploadLocks`: one serial counter per owner to serialize quota checks inside MongoDB transactions. Published data and temporary data each have a 128 MiB logical quota per owner, with a 4 KiB minimum charge per file or staged chunk. Up to 180 chunk POSTs per minute per owner use the rateLimits collection.
- `chunks`: fileId, version, index, iv, ct (ciphertext with the 16-byte GCM tag appended)
- Store all binary values as BinData/Buffer, not base64 strings.

## Crypto rules (never break these)

- Never use `Math.random()`. Use `crypto.getRandomValues` or `crypto.subtle.generateKey`.
- Never reuse an IV with the same key. New random 96-bit IV for every encryption.
- One random 256-bit file key per file. New file key when access is revoked.
- AAD for chunks = { fileId, version, index, isLast }. AAD for private keys = { userId, type }. AAD for filenames = { fileId, version, field: "name" }.
- Sign SHA-256 of all ciphertext chunk hashes + fileId + version + ownerId + encName, in a fixed canonical order.
- Verify the signature and version before decrypting on download. Reject on any failure.
- KEK and imported private keys are non-extractable `CryptoKey` objects, kept in memory only, cleared on logout.
- `src/lib/files/client.ts` handles trust checks, preview, transfer, sharing and rotation. `src/lib/files/store.ts` handles server validation, quota, collections, publication and session enforcement.
- GET /api/files returns both owner public keys. Require contactStatus trusted before reading a shared name or file. Use local keys for own files and pinned email for trusted contacts. Never trust a recipient label from the server.
- Verify the signed hash list before showing a name. On download, rebuild the signed data from actual chunks. Older files without hashes require download to verify. A change of pinned keys blocks the file. VerifySignerDialog is optional and upgrades a first-use pin to verified.
- Contact trust is trust on first use (TOFU), as in SSH and Signal. `contactStatus` pins a new contact automatically. Different keys, a damaged pin, or a new user ID with an already pinned email are "changed" and blocked. Never add a way to accept a changed key, and never downgrade a verified pin. Normalize emails with `normalizeEmail` before comparing or pinning them.
- Before a revoke re-wraps the file key, every remaining user must pass `contactStatus`. Stop before uploading anything if one is "changed".
- TOFU limitation: a server that is malicious at the very first contact can hand out its own key. Only comparing fingerprints reveals it, so keep that option visible.
- Never log, persist in localStorage, or send keys, passwords or plaintext.
- Return the same generic error for a wrong key and tampered data.
- Never commit `.env` files or secrets.

## Design

Match the mockups in `design/` (`login.png`, `files.png`). Dark UI with one vivid purple accent.

- Background `#232325`, surfaces and inputs `#2E2E33`, borders `#5C5C63`, row dividers `#3A3A3F`
- Accent purple `#C000FF` (primary buttons, table header underline, wax seal, file icons)
- Text `#F2F2F2`, muted text `#A9A9B0`
- Status: "Verified" in light purple `#E07BFF` with a check icon, "Blocked" in coral `#F0806A` with a warning icon
- Typography: heavy, tight grotesque for headings (use Geist from Next.js unless told otherwise), bold labels
- Login: split screen. Left half is purple with the white "Secure Cloud Storage" wordmark at top and a dark envelope with a purple wax seal and keyhole at the bottom (build it in SVG). Right half is the sign-in form: Email, Password, purple "Sign in" button, outlined "Use my recovery key" button.
- Files page: table with columns Name, Signed by, Size, Changed, Check. "Signature valid" means the signed metadata and version checks passed. Show "Verified" only after checking downloaded content. Remember failed download integrity checks as "Blocked" per user, file and version across refreshes. Under "Signed by", show "Known contact" or "Verified contact" for other people's files.
- Recovery key is future work: show the button but disabled, with a "Coming soon" tooltip.

## Team and ownership

Two members. Each owns files and stages. Before editing, ask which member is working
in this session, and only edit that member's files plus shared files. If a task needs
a change in the other member's files, describe the change instead of making it.

| Area                                                                                | Owner   | Files                                                                              |
| ------------------------------------------------------------------------------------ | ------- | ----------------------------------------------------------------------------------- |
| Key derivation (Argon2id + HKDF)                                                    | Zee     | `src/lib/crypto/kdf.ts`                                                             |
| Key pairs, locking private keys with the KEK                                        | Zee     | `src/lib/crypto/asymmetric.ts` (key generation part), `src/lib/crypto/keystore.ts`  |
| File-key wrapping and unwrapping (ECIES)                                            | Zee     | `src/lib/crypto/wrap.ts`                                                            |
| Register, login, logout, password change                                            | Zee     | `src/app/(auth)/`, `src/app/api/auth/`                                              |
| Sharing + fingerprints                                                              | Zee     | `src/app/api/users/`, share UI, `src/lib/crypto/fingerprint.ts`, `src/lib/crypto/share.ts`, `src/lib/crypto/contacts.ts` |
| Chunked AES-GCM encryption + AAD                                                    | Partner | `src/lib/crypto/symmetric.ts`, `src/lib/crypto/aad.ts`                              |
| Encrypted filenames                                                                 | Partner | `src/lib/crypto/symmetric.ts`                                                       |
| Ed25519 signing and verification                                                    | Partner | `src/lib/crypto/signature.ts`                                                       |
| Files API including PATCH sharing, transfer and rollback checks                                  | Partner | `src/lib/files/`, `src/app/api/files/`, `src/app/api/chunks/`, files UI                               |
| Revocation (re-encrypt with a new file key)                                         | Partner | `src/app/api/revoke/`                                                              |
| Attack tests                                                                        | Partner | `tests/attacks/`                                                                   |
| Shared: UI shell and design tokens, API helpers, MongoDB schema, deployment, README | Both    | `src/app/layout.tsx`, `src/app/globals.css`, `src/lib/db.ts`, `README.md`           |

Each member writes the unit tests for their own crypto files and the report sections for their own areas.
Commit with your own Git account so contributions are visible.

## Interface between the two halves

Agree on these before Stage 2 and don't change them without telling the other member.

```ts
// src/lib/crypto/wrap.ts  (owner: Zee)
// Wraps a 256-bit AES-GCM file key for one recipient. `fileKey` must have
// been generated with `extractable: true` — wrapping needs to export its
// raw bytes to encrypt them.
wrapFileKey(fileKey: CryptoKey, recipientPublicKey: CryptoKey, context: { fileId, version, userId })
  → Promise<{ wrappedKey: Uint8Array, iv: Uint8Array, ephPub: Uint8Array }>

// Unwraps a file key with the current user's key pair. Throws on any failure.
// NOTE: takes `myPublicKey` in addition to `myPrivateKey` — Web Crypto has no
// way to recover a public key from a private X25519 CryptoKey, and the HKDF
// salt (ephemeral public key + recipient public key) needs it to reconstruct
// the same wrapping key the wrap side derived.
// The result is non-extractable by default. Only share.ts passes `{ extractable: true }`,
// because re-wrapping needs the raw bytes. Downloads must keep the default.
unwrapFileKey(wrapped: { wrappedKey, iv, ephPub }, myPrivateKey: CryptoKey, myPublicKey: CryptoKey, context: { fileId, version, userId }, options?: { extractable?: boolean })
  → Promise<CryptoKey>   // AES-GCM, usages ['encrypt', 'decrypt']

// src/lib/crypto/keystore.ts  (owner: Zee)
// Returns the logged-in user's unlocked keys (in memory only).
getSession() → { userId, encPrivateKey: CryptoKey, signPrivateKey: CryptoKey, encPublicKey: CryptoKey, signPublicKey: CryptoKey }
```

The partner's upload code generates the file key, calls `wrapFileKey` for the owner, and signs with
`getSession().signPrivateKey`. The download code calls `unwrapFileKey`, verifies, then decrypts.

## Build stages (do one at a time)

0. Setup (both): Next.js project, MongoDB connection, folder structure, README, .gitignore, design tokens, login and files page UI with mock data
1. Key management and login (Zee): register, Argon2id + HKDF, key pairs, encrypted private keys, login, logout, `keystore.ts`, `wrap.ts` with unit tests
   1b. In parallel (Partner): `symmetric.ts`, `aad.ts`, `signature.ts` with unit tests, using mock keys
2. Encrypted upload and download (Partner): chunking (1 MB), AES-GCM with AAD, encrypted filenames, Ed25519 signature, wrap file key via `wrapFileKey`, download with verify then decrypt
3. Sharing: Zee owns fingerprints, contact pinning, login key checks, recipient lookup, re-wrapping and the share dialog. Hanan owns PATCH /api/files and the files page integration.
4. Revocation (Partner) and password change (Zee): re-encrypt with a new file key in a MongoDB transaction; password change re-encrypts only private keys
5. Testing (both): each member's unit tests, Cypress flows, attack tests (tampering, rollback, key substitution, file swap, chunk reorder/drop, wrong password, access after revoke)

## How to work with me

- Start each stage in plan mode and wait for my approval before editing.
- Keep changes small and explain every crypto decision in plain words so I can defend it in the Q&A.
- After each stage, list the files changed and how to test them, then suggest a commit message.
- I must declare AI use in the report: at the end of each stage, add a short entry to `AI_USAGE.md` (what you helped with, which files, what I should verify).
