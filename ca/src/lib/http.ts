import { requireEnv } from "./env";

/** An error whose message is safe to show to the user. */
export class PublicError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** Lets only the main app's pages call the CA from a browser. */
function corsHeaders(): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": requireEnv("ALLOWED_ORIGIN"),
    "Access-Control-Allow-Methods": "POST",
    "Access-Control-Allow-Headers": "Content-Type",
    "Cache-Control": "no-store",
    Vary: "Origin",
  };
}

export function OPTIONS(): Response {
  return new Response(null, { status: 204, headers: corsHeaders() });
}

/** Wraps a JSON POST handler with CORS headers and error handling. */
export function jsonPost(
  run: (body: Record<string, unknown>, request: Request) => Promise<{ status: number; body: unknown }>,
) {
  return async (request: Request): Promise<Response> => {
    const reply = (body: unknown, status: number) =>
      Response.json(body, { status, headers: corsHeaders() });
    try {
      // Browsers send JSON cross-origin only after a CORS preflight. Without
      // this check, another website could trigger emails with a plain form post.
      if (request.headers.get("content-type")?.split(";")[0] !== "application/json") {
        throw new PublicError(400, "Invalid request");
      }
      const body: unknown = await request.json().catch(() => null);
      if (typeof body !== "object" || body === null) throw new PublicError(400, "Invalid request");
      const result = await run(body as Record<string, unknown>, request);
      return reply(result.body, result.status);
    } catch (error) {
      if (error instanceof PublicError) return reply({ error: error.message }, error.status);
      // The name only: messages could contain emails or database details.
      console.error("CA request failed:", error instanceof Error ? error.name : "unknown");
      return reply({ error: "The certificate service is unavailable." }, 503);
    }
  };
}
