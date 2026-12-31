import { createPublicKey, generateKeyPairSync, verify } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as requestRoute from "../src/app/api/request/route";
import * as verifyRoute from "../src/app/api/verify/route";
import { CERTIFICATE_LIFETIME_MS, certificateBytes, type Certificate } from "../src/lib/certificate";

interface Doc {
  _id: string;
  expiresAt: Date;
  attempts: number;
  count: number;
  codeHash: Buffer;
}
const fake = vi.hoisted(() => ({
  pending: new Map<string, unknown>(),
  buckets: new Map<string, unknown>(),
  sent: [] as { to: string; code: string }[],
  sendFails: false,
}));

vi.mock("../src/lib/email", () => ({
  sendCode: async (to: string, code: string) => {
    if (fake.sendFails) throw new Error("SES down");
    fake.sent.push({ to, code });
  },
}));
// Each fake operation runs in one step, like the atomic MongoDB ones it stands for.
vi.mock("../src/lib/db", () => ({
  getCollections: async () => ({
    pending: {
      insertOne: async (doc: Doc) => void fake.pending.set(doc._id, doc),
      findOneAndUpdate: async (filter: {
        _id: string;
        attempts: { $lt: number };
        expiresAt: { $gt: Date };
      }) => {
        const doc = fake.pending.get(filter._id) as Doc | undefined;
        if (!doc || doc.attempts >= filter.attempts.$lt || doc.expiresAt <= filter.expiresAt.$gt) return null;
        doc.attempts++;
        return { ...doc };
      },
      findOne: async (filter: {
        _id: string;
        attempts: { $gte: number };
        expiresAt: { $gt: Date };
      }) => {
        const doc = fake.pending.get(filter._id) as Doc | undefined;
        if (!doc || doc.attempts < filter.attempts.$gte || doc.expiresAt <= filter.expiresAt.$gt) return null;
        return { ...doc };
      },
      deleteOne: async ({ _id }: Doc) => ({ deletedCount: fake.pending.delete(_id) ? 1 : 0 }),
    },
    rateLimits: {
      findOneAndUpdate: async ({ _id }: Doc) => {
        const doc = (fake.buckets.get(_id) ?? { count: 0 }) as Doc;
        doc.count++;
        fake.buckets.set(_id, doc);
        return { ...doc };
      },
    },
  }),
}));

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const ORIGIN = "https://app.example";
const alice = {
  email: "alice@example.com",
  userId: "3b241101-e2bb-4255-8caf-4136c566a962",
  encPublicKey: Buffer.alloc(32, 1).toString("base64"),
  signPublicKey: Buffer.alloc(32, 2).toString("base64"),
};

function call(handler: (r: Request) => Promise<Response>, body: unknown, headers = {}) {
  return handler(
    new Request("https://ca.example", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
    }),
  );
}
const ask = (changes = {}, ip = "1.1.1.1") =>
  call(requestRoute.POST, { ...alice, ...changes }, { "x-forwarded-for": ip });
const confirm = (requestId: string, code: string, extra = {}) =>
  call(verifyRoute.POST, { requestId, code, ...extra });

async function askForCode() {
  const { requestId } = await (await ask()).json();
  return { requestId: requestId as string, code: fake.sent.at(-1)!.code };
}
const wrong = (code: string) => (code === "00000000" ? "00000001" : "00000000");

beforeEach(() => {
  fake.pending.clear();
  fake.buckets.clear();
  fake.sent.length = 0;
  fake.sendFails = false;
  vi.stubEnv("ALLOWED_ORIGIN", ORIGIN);
  vi.stubEnv("CODE_SECRET", "test-secret");
  vi.stubEnv("CA_SIGNING_KEY", privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"));
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("requesting a code", () => {
  it("emails an 8-digit code to the normalized address and never returns it", async () => {
    const response = await ask({ email: " Alice@Example.COM " });
    expect(response.status).toBe(202);
    const [{ to, code }] = fake.sent;
    expect(to).toBe(alice.email);
    expect(code).toMatch(/^\d{8}$/);
    expect(await response.text()).not.toContain(code);
    // The database holds an HMAC, not the code.
    expect(JSON.stringify([...fake.pending.values()])).not.toContain(code);
  });

  it.each([
    { email: "not an email" },
    { email: "a@example.com,b@example.com" },
    { email: "a@example.com\nBcc: b@example.com" },
    { userId: "alice" },
    { encPublicKey: "AAAA" },
    { signPublicKey: 5 },
  ])("refuses bad input: %j", async (changes) => {
    expect((await ask(changes)).status).toBe(400);
    expect(fake.sent).toEqual([]);
  });

  it("allows 5 codes per email, also across IPs and in parallel", async () => {
    const all = await Promise.all(Array.from({ length: 8 }, (_, i) => ask({}, `10.0.0.${i}`)));
    expect(all.filter((r) => r.status === 202)).toHaveLength(5);
    expect(all.filter((r) => r.status === 429)).toHaveLength(3);
    expect(fake.sent).toHaveLength(5);
  });

  it("allows 20 codes per IP", async () => {
    const statuses = [];
    for (let i = 0; i < 21; i++) statuses.push((await ask({ email: `user${i}@example.com` })).status);
    expect(statuses.filter((s) => s === 202)).toHaveLength(20);
    expect(statuses[20]).toBe(429);
  });

  it("keeps nothing if the email can't be sent", async () => {
    fake.sendFails = true;
    expect((await ask()).status).toBe(502);
    expect(fake.pending.size).toBe(0);
  });
});

describe("confirming a code", () => {
  it("signs the keys stored with the request, not ones sent with the code", async () => {
    const { requestId, code } = await askForCode();
    const evil = Buffer.alloc(32, 9).toString("base64");
    const response = await confirm(requestId, code, { encPublicKey: evil, email: "mallory@example.com" });
    const { certificate } = (await response.json()) as { certificate: Certificate };
    expect(certificate).toMatchObject(alice);
    expect(certificate.expiresAt - certificate.issuedAt).toBe(CERTIFICATE_LIFETIME_MS);
    const signature = Buffer.from(certificate.signature, "base64");
    expect(verify(null, certificateBytes(certificate), createPublicKey(publicKey.export({ format: "pem", type: "spki" })), signature)).toBe(true);
  });

  it("accepts a code only once, also in parallel", async () => {
    const { requestId, code } = await askForCode();
    const all = await Promise.all([1, 2, 3].map(() => confirm(requestId, code)));
    expect(all.map((r) => r.status).sort()).toEqual([200, 400, 400]);
    expect((await confirm(requestId, code)).status).toBe(400);
  });

  it("allows four wrong guesses, then the right code", async () => {
    const { requestId, code } = await askForCode();
    for (let i = 0; i < 4; i++) expect((await confirm(requestId, wrong(code))).status).toBe(400);
    expect((await confirm(requestId, code)).status).toBe(200);
  });

  const tooMany = { error: "Too many attempts. Request a new code." };
  const rejected = { error: "Wrong or expired code." };

  it("says there were too many attempts from the fifth wrong guess on", async () => {
    const { requestId, code } = await askForCode();
    for (let i = 0; i < 4; i++) {
      const response = await confirm(requestId, wrong(code));
      expect([response.status, await response.json()]).toEqual([400, rejected]);
    }
    // The right code gets the same answer as a wrong one, so it isn't revealed.
    for (const guess of [wrong(code), wrong(code), code]) {
      const response = await confirm(requestId, guess);
      expect([response.status, await response.json()]).toEqual([429, tooMany]);
    }
  });

  it("refuses even the right code after five parallel wrong guesses", async () => {
    const { requestId, code } = await askForCode();
    await Promise.all(Array.from({ length: 5 }, () => confirm(requestId, wrong(code))));
    expect((await confirm(requestId, code)).status).toBe(429);
  });

  it("accepts a new code after too many attempts", async () => {
    const first = await askForCode();
    for (let i = 0; i < 5; i++) await confirm(first.requestId, wrong(first.code));
    const second = await askForCode();
    expect((await confirm(second.requestId, second.code)).status).toBe(200);
  });

  it("gives the generic answer once a used-up code has expired", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { requestId, code } = await askForCode();
    for (let i = 0; i < 5; i++) await confirm(requestId, wrong(code));
    vi.setSystemTime(Date.now() + 10 * 60_000);
    const response = await confirm(requestId, code);
    expect([response.status, await response.json()]).toEqual([400, rejected]);
  });

  it("refuses a code after 10 minutes", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const early = await askForCode();
    const late = await askForCode();
    vi.setSystemTime(Date.now() + 10 * 60_000 - 1);
    expect((await confirm(early.requestId, early.code)).status).toBe(200);
    vi.setSystemTime(Date.now() + 1);
    expect((await confirm(late.requestId, late.code)).status).toBe(400);
  });

  it("refuses a code from another request", async () => {
    const first = await askForCode();
    let second = await askForCode();
    if (second.code === first.code) second = await askForCode();
    expect((await confirm(first.requestId, second.code)).status).toBe(400);
  });

  it("gives the same answer for wrong and unknown requests", async () => {
    const { requestId, code } = await askForCode();
    const a = await confirm(requestId, wrong(code));
    const b = await confirm("unknown", code);
    expect([a.status, await a.text()]).toEqual([b.status, await b.text()]);
  });
});

describe("browser access", () => {
  it("names only the main app as an allowed origin, also on errors", async () => {
    const responses = [requestRoute.OPTIONS(), verifyRoute.OPTIONS(), await ask(), await ask({ userId: "x" })];
    for (const r of responses) expect(r.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
  });

  it("refuses form posts, which skip the CORS check", async () => {
    const response = await call(requestRoute.POST, alice, { "Content-Type": "text/plain" });
    expect(response.status).toBe(400);
    expect(fake.sent).toEqual([]);
  });

  it("hides internal errors", async () => {
    vi.stubEnv("CODE_SECRET", "");
    const response = await ask();
    expect(response.status).toBe(503);
    expect(await response.text()).not.toContain("CODE_SECRET");
  });
});
