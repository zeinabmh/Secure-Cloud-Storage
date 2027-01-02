# Secure Cloud Storage

Zero-knowledge encrypted file storage and sharing. Files are encrypted, signed and wrapped in the browser, so the server stores only ciphertext. It can't read files, change them unnoticed, or swap anyone's keys.



## How it works

| Mechanism | Role |
|---|---|
| AES-256-GCM | Encrypts each 1 MB chunk, the file name and the private keys. Associated data binds every chunk to its file, version and position |
| X25519 (ECIES) | Wraps each file key for each user who has access |
| Ed25519 | Signs every file version and access grant; the CA signs certificates |
| Argon2id + HKDF-SHA-256 | Turn the password into an auth key (the server keeps only its SHA-256) and a key that locks the private keys |

All primitives come from the browser's Web Crypto API, except Argon2id (hash-wasm). Design, attacks tested and limitations are in [file protection and demo notes](https://github.com/zeinabmh/Secure-Cloud-Storage/blob/main/docs/file-protection.md).

**Stack:** Next.js, TypeScript, MongoDB Atlas, Vitest. The certificate authority in `ca/` is a second Next.js app that sends codes through Amazon SES.

## Getting started

1. Use Node.js 24, then run `npm ci`.
2. Copy `.env.local.example` to `.env.local` and fill in:
   - `MONGODB_URI`: a MongoDB Atlas connection string. Use an individual database account on a transaction-capable replica set.
   - `AUTH_SALT_SECRET`: any long random string, for example from `openssl rand -hex 32`.
3. Run `npm run dev` and open http://localhost:3000.
4. Register, then sign in at `/login` to unlock `/files`.

A page reload clears the private keys from memory, so you need to unlock again. Keep all credentials out of Git.

## Tests and checks

```
npm test
npm run lint
npx tsc --noEmit
npm run build
```

The database test is opt-in. Point `MONGODB_URI` at a dedicated test database, then run this from the project directory in PowerShell:

```
$env:RUN_FILE_DB='1'
node --env-file=.env.local node_modules/vitest/vitest.mjs run tests/attacks/integration.test.ts
Remove-Item Env:RUN_FILE_DB
```

It creates and drops only randomly prefixed test collections.

## Certificate authority (simulated)

`ca/` is a separate app that checks an email address with a code and signs the user's public keys. It is off unless both `NEXT_PUBLIC_CA_` variables are set. It is simulated: the same team runs both apps, so it adds no independent trust.

When it is on:

- New accounts must confirm their email to finish registering. Existing accounts are asked after login and can't share until they do.
- Contacts without a valid certificate show "This user is not certified". You can't share with them or open their files until they verify their email.
- When you revoke someone, people without a valid certificate lose access too. The app lists them and asks first.
- If a contact's certificate was seen before and then disappears, they are blocked.

When it is off, contacts are trusted on first use. Fingerprints are used only internally, to notice a changed key.

### Run it locally

1. In `ca/`, run `npm ci`, then `npm run generate-key`.
2. Copy `ca/.env.local.example` to `ca/.env.local` and fill it in. Use a separate Atlas project. Leave `SES_FROM` empty to print codes in the terminal.
3. In the main `.env.local`, set `NEXT_PUBLIC_CA_URL=http://localhost:3001` and the `NEXT_PUBLIC_CA_PUBLIC_KEY` that was printed.
4. Run `npm run dev` in both folders. Run `npm test` in `ca/` for its own tests.

While Amazon SES is in its sandbox, it sends codes only to addresses verified there.

