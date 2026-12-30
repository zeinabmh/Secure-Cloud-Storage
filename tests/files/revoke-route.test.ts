import { beforeEach, expect, it, vi } from "vitest";
import { POST } from "@/app/api/revoke/route";

// The real route and its membership checks, with the database faked.
const fake = vi.hoisted(() => {
  const [owner, bob, carol, dave] = Array.from({ length: 4 }, () => crypto.randomUUID());
  return { owner, bob, carol, dave, fileId: crypto.randomUUID(), replaced: vi.fn() };
});
const { owner, bob, carol, dave, fileId } = fake;

vi.mock("@/lib/auth/session", () => ({ requireSession: async () => ({ userId: fake.owner }) }));
vi.mock("@/lib/db", () => {
  const collection = () => ({
    createIndex: async () => "",
    findOne: async () => ({
      size: 1,
      version: 1,
      access: [fake.owner, fake.bob, fake.carol, fake.dave].map((userId) => ({
        userId,
        encPublicKey: Buffer.alloc(32, 1),
      })),
    }),
    replaceOne: async (_: unknown, doc: { access: { userId: string }[] }) => {
      fake.replaced(doc.access.map((grant) => grant.userId));
      return { modifiedCount: 1 };
    },
    deleteMany: async () => ({}),
  });
  const session = { withTransaction: (work: () => Promise<void>) => work() };
  const withSession = (work: (s: typeof session) => Promise<void>) => work(session);
  return { default: Promise.resolve({ db: () => ({ collection }), withSession }) };
});
// Publishing chunks isn't what is tested here.
vi.mock("@/lib/files/store", async (load) => ({ ...(await load<object>()), publish: async () => {} }));

beforeEach(() => fake.replaced.mockClear());

const b64 = (length: number) => Buffer.alloc(length, 1).toString("base64");

async function send(removed: unknown, keep: string[]) {
  const access = keep.map((userId) => ({
    userId,
    iv: b64(12),
    ephPub: b64(32),
    proof: b64(64),
    wrappedKey: b64(48),
    encPublicKey: b64(32),
  }));
  const response = await POST(
    new Request("https://app.example/api/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fileId,
        version: 2,
        size: 1,
        uploadId: crypto.randomUUID(),
        encName: { iv: b64(12), ct: b64(20) },
        signature: b64(64),
        access,
        removed,
      }),
    }),
  );
  return response.status;
}

it("removes everyone who is named, in one step", async () => {
  expect(await send([bob, carol], [owner, dave])).toBe(200);
  expect(fake.replaced).toHaveBeenCalledExactlyOnceWith([owner, dave]);
});

it.each([
  ["a member disappears without being named", [bob], [owner, dave]],
  ["a named person keeps access", [bob, carol], [owner, carol, dave]],
  ["a named person never had access", [bob, crypto.randomUUID()], [owner, carol, dave]],
  ["the owner is named", [owner, bob], [owner, carol, dave]],
  ["someone is named twice", [bob, bob], [owner, carol, dave]],
  ["nobody is named", [], [owner, bob, carol, dave]],
  ["the list isn't a list", bob, [owner, carol, dave]],
])("refuses if %s", async (_, removed, keep) => {
  expect(await send(removed, keep)).toBe(400);
  expect(fake.replaced).not.toHaveBeenCalled();
});
