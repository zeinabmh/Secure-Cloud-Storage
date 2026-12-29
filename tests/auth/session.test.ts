import { createHash } from "node:crypto";
import { beforeEach, expect, it, vi } from "vitest";
import {
  createSession,
  destroySession,
  requireSession,
  SESSION_COOKIE_NAME,
  validateSessionToken,
} from "@/lib/auth/session";

// In-memory stand-ins for the browser's cookie jar and the sessions collection.
const fake = vi.hoisted(() => ({
  cookies: new Map<string, string>(),
  rows: new Map<string, { userId: string; expiresAt: Date }>(),
}));
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) =>
      fake.cookies.has(name) ? { value: fake.cookies.get(name) } : undefined,
    set: (name: string, value: string) => fake.cookies.set(name, value),
    delete: (name: string) => fake.cookies.delete(name),
  }),
}));
vi.mock("@/lib/auth/db", () => ({
  getSessionsCollection: async () => ({
    insertOne: async ({ _id, ...row }: { _id: Buffer; userId: string; expiresAt: Date }) =>
      fake.rows.set(_id.toString("hex"), row),
    deleteOne: async ({ _id }: { _id: Buffer }) => fake.rows.delete(_id.toString("hex")),
    findOne: async ({ _id, expiresAt }: { _id: Buffer; expiresAt: { $gt: Date } }) => {
      const row = fake.rows.get(_id.toString("hex"));
      return row && row.expiresAt > expiresAt.$gt ? row : null;
    },
  }),
}));

const token = () => fake.cookies.get(SESSION_COOKIE_NAME);

beforeEach(() => {
  fake.cookies.clear();
  fake.rows.clear();
});

it("creates a session without a previous cookie and stores only the token's hash", async () => {
  await createSession("alice");
  expect(await requireSession()).toEqual({ userId: "alice" });
  const hash = createHash("sha256").update(token()!).digest("hex");
  expect([...fake.rows.keys()]).toEqual([hash]);
});

it("replaces this browser's previous session, so its old token stops working", async () => {
  await createSession("alice");
  const oldToken = token();
  await createSession("alice");
  expect(token()).not.toBe(oldToken);
  expect(await validateSessionToken(oldToken)).toBeNull();
  expect(await requireSession()).toEqual({ userId: "alice" });
  expect(fake.rows.size).toBe(1);
});

it("also replaces the session of a different user in the same browser", async () => {
  await createSession("alice");
  const aliceToken = token();
  await createSession("bob");
  expect(await validateSessionToken(aliceToken)).toBeNull();
  expect(await requireSession()).toEqual({ userId: "bob" });
});

it("keeps the user's sessions on other devices", async () => {
  await createSession("alice");
  const otherDevice = token();
  fake.cookies.clear();
  await createSession("alice");
  await createSession("alice");
  expect(await validateSessionToken(otherDevice)).toEqual({ userId: "alice" });
  expect(fake.rows.size).toBe(2);
});

it("accepts a cookie whose session no longer exists", async () => {
  fake.cookies.set(SESSION_COOKIE_NAME, "stale");
  await createSession("alice");
  expect(await requireSession()).toEqual({ userId: "alice" });
});

it("leaves no session behind when signing out after an unlock", async () => {
  await createSession("alice");
  await createSession("alice");
  await destroySession();
  expect(fake.rows.size).toBe(0);
  expect(token()).toBeUndefined();
});
