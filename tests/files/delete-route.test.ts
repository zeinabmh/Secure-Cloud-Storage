import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as chunksRoute from "@/app/api/chunks/route";
import * as filesRoute from "@/app/api/files/route";
import { generateUserKeyPairs } from "@/lib/crypto/asymmetric";
import { clearSession, setSession } from "@/lib/crypto/keystore";
import { deleteFile, errorText, type Item } from "@/lib/files/client";

type Doc = Record<string, unknown>;

// The real routes on a small in-memory database that can roll back.
const fake = vi.hoisted(() => {
  const state = {
    user: null as string | null,
    data: {} as Record<string, Record<string, unknown>[]>,
    failOn: null as string | null,
    /** Copies the lists. The documents are never changed in place. */
    copy: () =>
      Object.fromEntries(Object.entries(state.data).map(([name, docs]) => [name, [...docs]])),
  };
  return state;
});

vi.mock("@/lib/auth/session", () => ({
  requireSession: async () => (fake.user ? { userId: fake.user } : null),
}));

vi.mock("@/lib/db", () => {
  const transaction = {
    withTransaction: async (work: () => Promise<unknown>) => {
      const before = fake.copy();
      try {
        return await work();
      } catch (error) {
        fake.data = before;
        throw error;
      }
    },
  };
  const matches = (doc: Doc, filter: Doc) =>
    Object.entries(filter).every(([key, value]) => {
      if (key === "access.userId") return (doc.access as Doc[]).some((g) => g.userId === value);
      const wanted = value as { $in?: unknown[] };
      return wanted?.$in ? wanted.$in.includes(doc[key]) : doc[key] === value;
    });
  const collection = (name: string) => {
    const find = (filter: Doc) => (fake.data[name] ?? []).filter((doc) => matches(doc, filter));
    const remove = async (docs: Doc[], options?: { session?: unknown }) => {
      // Outside the transaction, a failure halfway couldn't be undone.
      if (options?.session !== transaction) throw new Error("Not in the transaction");
      if (fake.failOn === name) throw new Error("Database failure");
      fake.data[name] = (fake.data[name] ?? []).filter((doc) => !docs.includes(doc));
      return { deletedCount: docs.length };
    };
    return {
      createIndex: async () => "",
      findOne: async (filter: Doc) => find(filter)[0] ?? null,
      find: (filter: Doc) => {
        const rows = { sort: () => rows, toArray: async () => find(filter) };
        return rows;
      },
      deleteOne: (filter: Doc, options?: object) => remove(find(filter).slice(0, 1), options),
      deleteMany: (filter: Doc, options?: object) => remove(find(filter), options),
    };
  };
  const withSession = (work: (s: typeof transaction) => Promise<unknown>) => work(transaction);
  return { default: Promise.resolve({ db: () => ({ collection }), withSession }) };
});

const [owner, friend, stranger, target, other] = Array.from({ length: 5 }, () =>
  crypto.randomUUID(),
);

const file = (fileId: string) => ({
  _id: fileId,
  ownerId: owner,
  version: 2,
  size: 1,
  totalChunks: 1,
  changedAt: new Date(),
  encName: { iv: Buffer.alloc(12), ct: Buffer.alloc(17) },
  signature: Buffer.alloc(64),
  access: [owner, friend].map((userId) => ({
    userId,
    iv: Buffer.alloc(12),
    ephPub: Buffer.alloc(32),
    wrappedKey: Buffer.alloc(48),
    proof: Buffer.alloc(64),
    encPublicKey: Buffer.alloc(32),
  })),
});
const chunk = (fileId: string, version: number) => ({
  fileId,
  version,
  index: 0,
  iv: Buffer.alloc(12),
  ct: Buffer.alloc(17),
});

beforeEach(() => {
  fake.user = owner;
  fake.failOn = null;
  fake.data = {
    files: [file(target), file(other)],
    chunks: [chunk(target, 2), chunk(other, 2)],
    pendingChunks: [
      { ...chunk(target, 3), ownerId: owner },
      { ...chunk(other, 3), ownerId: owner },
    ],
    uploadLocks: [{ _id: owner, serial: 3 }],
    users: [],
  };
});

afterEach(() => {
  clearSession();
  vi.unstubAllGlobals();
});

const send = (body: unknown) =>
  filesRoute.DELETE(
    new Request("https://app.example/api/files", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  );

async function listed(user: string) {
  fake.user = user;
  const response = await filesRoute.GET(new Request("https://app.example/api/files"));
  return ((await response.json()) as Item[]).map((item) => item.fileId);
}

async function chunkStatus(user: string) {
  fake.user = user;
  const url = `https://app.example/api/chunks?fileId=${target}&version=2&index=0`;
  return (await chunksRoute.GET(new Request(url))).status;
}

it("deletes the owner's file with all its chunks, and nothing else", async () => {
  expect((await send({ fileId: target })).status).toBe(200);
  expect(fake.data.files.map((doc) => doc._id)).toEqual([other]);
  expect(fake.data.chunks.map((doc) => doc.fileId)).toEqual([other]);
  expect(fake.data.pendingChunks.map((doc) => doc.fileId)).toEqual([other]);
  // Belongs to the owner's whole account, not to one file.
  expect(fake.data.uploadLocks).toHaveLength(1);
});

it("takes the file away from the people it was shared with", async () => {
  expect(await listed(friend)).toEqual([target, other]);
  expect(await chunkStatus(friend)).toBe(200);
  fake.user = owner;
  await send({ fileId: target });
  expect(await listed(friend)).toEqual([other]);
  expect(await chunkStatus(friend)).toBe(403);
});

it.each([
  ["someone it is shared with", friend, target],
  ["a stranger", stranger, target],
  ["the owner, if the file doesn't exist", owner, crypto.randomUUID()],
])("answers 403 to %s and deletes nothing", async (_, user, fileId) => {
  const before = fake.copy();
  fake.user = user;
  expect((await send({ fileId })).status).toBe(403);
  expect(fake.data).toEqual(before);
});

it("answers 401 without a session and deletes nothing", async () => {
  const before = fake.copy();
  fake.user = null;
  expect((await send({ fileId: target })).status).toBe(401);
  expect(fake.data).toEqual(before);
});

it.each([undefined, "x", { $ne: null }])("refuses %j as a file ID", async (fileId) => {
  const before = fake.copy();
  expect((await send({ fileId })).status).toBe(400);
  expect(fake.data).toEqual(before);
});

it.each(["chunks", "pendingChunks"])("keeps everything if deleting %s fails", async (name) => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const before = fake.copy();
  fake.failOn = name;
  expect((await send({ fileId: target })).status).toBe(503);
  expect(fake.data).toEqual(before);
  vi.restoreAllMocks();
});

describe("in the browser", () => {
  async function signIn(safeMode: boolean) {
    const { encKeyPair, signKeyPair } = await generateUserKeyPairs();
    setSession({
      userId: owner,
      encPrivateKey: encKeyPair.privateKey,
      encPublicKey: encKeyPair.publicKey,
      signPrivateKey: signKeyPair.privateKey,
      signPublicKey: signKeyPair.publicKey,
      safeMode,
    });
    const fetcher = vi.fn((path: string, options: RequestInit) =>
      filesRoute.DELETE(new Request("https://app.example" + path, options)),
    );
    vi.stubGlobal("fetch", fetcher);
    return fetcher;
  }
  // A Blocked file: nothing in it can be verified.
  const blocked = { fileId: target, signature: "broken" } as Item;

  it("deletes a file that can't be verified", async () => {
    await signIn(false);
    await deleteFile(blocked);
    expect(fake.data.files.map((doc) => doc._id)).toEqual([other]);
  });

  it("refuses in safe mode and sends nothing", async () => {
    const fetcher = await signIn(true);
    const error = await deleteFile(blocked).catch((e) => e);
    expect(errorText(error)).toBe("Deleting is disabled in safe mode.");
    expect(fetcher).not.toHaveBeenCalled();
    expect(fake.data.files).toHaveLength(2);
  });
});
