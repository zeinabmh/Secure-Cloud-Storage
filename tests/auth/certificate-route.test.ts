import { generateKeyPairSync } from "node:crypto";
import { NextRequest } from "next/server";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { issueCertificate } from "../../ca/src/lib/certificate";
import { GET, POST } from "@/app/api/users/certificate/route";

const fake = vi.hoisted(() => ({
  session: null as { userId: string } | null,
  user: {} as Record<string, unknown>,
}));
vi.mock("@/lib/auth/session", () => ({ requireSession: async () => fake.session }));
vi.mock("@/lib/auth/db", () => ({
  getUsersCollection: async () => ({
    findOne: async () => fake.user,
    updateOne: async (_: unknown, { $set }: { $set: object }) => Object.assign(fake.user, $set),
  }),
}));

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const signingKey = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64");
const subject = {
  email: "alice@example.com",
  userId: "alice",
  encPublicKey: Buffer.alloc(32, 1).toString("base64"),
  signPublicKey: Buffer.alloc(32, 2).toString("base64"),
};
const store = (certificate: unknown) =>
  POST(
    new NextRequest("http://localhost/api/users/certificate", {
      method: "POST",
      body: JSON.stringify({ certificate }),
    }),
  );

beforeEach(() => {
  fake.session = { userId: "alice" };
  fake.user = {
    _id: "alice",
    email: subject.email,
    encPublicKey: Buffer.alloc(32, 1),
    signPublicKey: Buffer.alloc(32, 2),
  };
  vi.stubEnv("NEXT_PUBLIC_CA_URL", "https://ca.example");
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");
  vi.stubEnv("NEXT_PUBLIC_CA_PUBLIC_KEY", raw.toString("base64"));
});
afterEach(() => vi.unstubAllEnvs());

it("stores the user's own certificate as binary and returns it unchanged", async () => {
  const certificate = issueCertificate(subject, signingKey, Date.now());
  expect((await store(certificate)).status).toBe(200);
  expect(fake.user.certificate).toMatchObject({ encPublicKey: Buffer.alloc(32, 1) });
  expect(await (await GET()).json()).toEqual({ email: subject.email, certificate });
});

it.each([
  ["another user", { userId: "mallory" }],
  ["another email", { email: "mallory@example.com" }],
  ["other keys", { encPublicKey: Buffer.alloc(32, 3).toString("base64") }],
])("refuses a real certificate for %s", async (_, changes) => {
  expect((await store(issueCertificate({ ...subject, ...changes }, signingKey, Date.now()))).status).toBe(400);
  expect(fake.user.certificate).toBeUndefined();
});

it("refuses expired, forged and malformed certificates", async () => {
  const valid = issueCertificate(subject, signingKey, Date.now());
  const forged = { ...valid, signature: Buffer.alloc(64).toString("base64") };
  for (const bad of [issueCertificate(subject, signingKey, 0), forged, null, "x", {}]) {
    expect((await store(bad)).status).toBe(400);
  }
  expect(fake.user.certificate).toBeUndefined();
});

it("needs a session, and does nothing while the CA is off", async () => {
  const certificate = issueCertificate(subject, signingKey, Date.now());
  vi.stubEnv("NEXT_PUBLIC_CA_URL", "");
  expect((await store(certificate)).status).toBe(404);
  fake.session = null;
  expect((await store(certificate)).status).toBe(401);
  expect((await GET()).status).toBe(401);
});
