import { createHash } from "node:crypto";
import { NextRequest } from "next/server";
import { beforeEach, expect, it, vi } from "vitest";
import { POST } from "@/app/api/auth/login/route";
import { SESSION_COOKIE_NAME } from "@/lib/auth/session";

const authKey = Buffer.alloc(32, 7);
const sha256 = (data: Buffer | string) => createHash("sha256").update(data).digest();

const fake = vi.hoisted(() => ({
  cookies: new Map<string, string>(),
  sessions: new Set<string>(),
  user: null as unknown,
}));
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) =>
      fake.cookies.has(name) ? { value: fake.cookies.get(name) } : undefined,
    set: (name: string, value: string) => fake.cookies.set(name, value),
  }),
}));
vi.mock("@/lib/auth/rateLimit", () => ({
  getClientIp: () => "test",
  isRateLimited: async () => false,
  recordEvent: async () => 1,
  resetBucket: async () => undefined,
}));
vi.mock("@/lib/auth/db", () => ({
  getUsersCollection: async () => ({ findOne: async () => fake.user }),
  getSessionsCollection: async () => ({
    insertOne: async ({ _id }: { _id: Buffer }) => fake.sessions.add(_id.toString("hex")),
    deleteOne: async ({ _id }: { _id: Buffer }) => fake.sessions.delete(_id.toString("hex")),
  }),
}));

const login = (key: Buffer) =>
  POST(
    new NextRequest("http://localhost/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email: "alice@example.invalid", authKey: key.toString("base64") }),
    }),
  );
const oldSession = sha256("old-token").toString("hex");

beforeEach(() => {
  const locked = { iv: Buffer.alloc(12), ct: Buffer.alloc(64) };
  fake.user = {
    _id: "alice",
    authKeyHash: sha256(authKey),
    encPublicKey: Buffer.alloc(32),
    signPublicKey: Buffer.alloc(32),
    encPrivateKey: locked,
    signPrivateKey: locked,
  };
  fake.cookies.clear();
  fake.cookies.set(SESSION_COOKIE_NAME, "old-token");
  fake.sessions.clear();
  fake.sessions.add(oldSession);
});

it("deletes the browser's previous session on a successful login", async () => {
  expect((await login(authKey)).status).toBe(200);
  const newToken = fake.cookies.get(SESSION_COOKIE_NAME)!;
  expect(newToken).not.toBe("old-token");
  expect([...fake.sessions]).toEqual([sha256(newToken).toString("hex")]);
});

it("keeps the previous session when the password is wrong", async () => {
  expect((await login(Buffer.alloc(32, 8))).status).toBe(401);
  expect(fake.cookies.get(SESSION_COOKIE_NAME)).toBe("old-token");
  expect([...fake.sessions]).toEqual([oldSession]);
});
