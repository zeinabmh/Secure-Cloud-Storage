/** Read when needed, not at import, so `next build` works without secrets. */
export function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing ${name} (see .env.local.example)`);
  return value;
}
