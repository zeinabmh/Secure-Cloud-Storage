const DEFAULT_RETURN_TO = "/files";

/**
 * Validates a `returnTo` query param before it's used in a redirect. This is
 * the only thing standing between that param and an open-redirect bug, so
 * it's deliberately conservative: the value must be a same-site relative
 * path (a single leading `/`, not `//` — browsers treat `//host/path` as
 * protocol-relative, i.e. an external redirect) and must not contain `://`
 * anywhere (catches `/redirect?to=https://evil.com` style payloads, and
 * schemes like `javascript:`, which don't start with `/` at all and are
 * rejected by the leading-slash check regardless). Anything that doesn't
 * pass falls back to the files page.
 */
export function sanitizeReturnTo(raw: string | null | undefined): string {
  if (!raw) return DEFAULT_RETURN_TO;
  if (!raw.startsWith("/")) return DEFAULT_RETURN_TO;
  if (raw.startsWith("//")) return DEFAULT_RETURN_TO;
  if (raw.includes("://")) return DEFAULT_RETURN_TO;
  return raw;
}
