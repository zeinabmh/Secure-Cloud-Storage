This is a [Next.js](https://nextjs.org) project bootstrapped with [`create-next-app`](https://nextjs.org/docs/app/api-reference/cli/create-next-app).

## Getting Started

First, run the development server:

```bash
npm run dev
# or
yarn dev
# or
pnpm dev
# or
bun dev
```

Open [http://localhost:3000](http://localhost:3000) with your browser to see the result.

### Environment variables

Copy `.env.local.example` to `.env.local` and fill in `MONGODB_URI` (MongoDB
Atlas connection string) and `AUTH_SALT_SECRET` (any long random string,
e.g. `openssl rand -hex 32`).

You can start editing the page by modifying `app/page.tsx`. The page auto-updates as you edit the file.

This project uses [`next/font`](https://nextjs.org/docs/app/building-your-application/optimizing/fonts) to automatically optimize and load [Geist](https://vercel.com/font), a new font family for Vercel.

## Learn More

To learn more about Next.js, take a look at the following resources:

- [Next.js Documentation](https://nextjs.org/docs) - learn about Next.js features and API.
- [Learn Next.js](https://nextjs.org/learn) - an interactive Next.js tutorial.

You can check out [the Next.js GitHub repository](https://github.com/vercel/next.js) - your feedback and contributions are welcome!

## Deploy on Vercel

The easiest way to deploy your Next.js app is to use the [Vercel Platform](https://vercel.com/new?utm_medium=default-template&filter=next.js&utm_source=create-next-app&utm_campaign=create-next-app-readme) from the creators of Next.js.

Check out our [Next.js deployment documentation](https://nextjs.org/docs/app/building-your-application/deploying) for more details.



## Encrypted files

Use Node.js 24 and npm ci. Configure .env.local using .env.local.example.
Use an individual Atlas database account with a transaction-capable replica set.
Keep all credentials out of Git. Run npm run dev and sign in at /login to unlock /files.
A page reload clears the in-memory private keys and requires another unlock.

Run npm test, npm run lint, npx tsc --noEmit and npm run build.
The database test is opt-in. In PowerShell use a dedicated test database in
MONGODB_URI and run the following from the project directory.

    $env:RUN_FILE_DB='1'
    node --env-file=.env.local node_modules/vitest/vitest.mjs run tests/attacks/integration.test.ts
    Remove-Item Env:RUN_FILE_DB

The test creates and drops only randomly prefixed test collections.
See [file protection and demo notes](docs/file-protection.md) for design,
verification steps, the AI declaration and known limitations.
