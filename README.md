# Secure Cloud Storage

Zero-knowledge encrypted cloud storage web app, built for the CENG625
Cryptography course. Files are encrypted in the browser before upload — the
server only ever stores ciphertext, wrapped keys, and signatures. See
[`CLAUDE.md`](./CLAUDE.md) for the full spec (architecture, data model,
crypto rules, design system, build stages, and the two-person ownership
split).

## Stack

- Next.js (App Router, TypeScript), deployed on Vercel
- Web Crypto API (`crypto.subtle`) for AES-GCM, HKDF, X25519, Ed25519, SHA-256
- `hash-wasm` for Argon2id
- MongoDB Atlas with the official `mongodb` driver
- Vitest for unit tests, Cypress for end-to-end tests
- Tailwind CSS v4, design tokens defined as CSS variables in `src/app/globals.css`

## Getting started

```bash
npm install
cp .env.local.example .env.local   # fill in your MongoDB Atlas connection string
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

## Project status

Currently on **Stage 0** (setup): project scaffolding, design tokens, the
Mongo connection helper, and the login page UI. See the "Build stages"
section of `CLAUDE.md` for what's next.

## Team

Work is split between two owners (Zee and Partner); see the ownership table
in `CLAUDE.md` for which files belong to whom.

## AI use

This project uses Claude Code for parts of the implementation. Each stage's
AI involvement is logged in [`AI_USAGE.md`](./AI_USAGE.md).
