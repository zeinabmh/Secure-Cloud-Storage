import { expect, it, vi } from "vitest";
import { GET } from "@/app/api/chunks/route";

const fixture = vi.hoisted(() => ({
  reader: crypto.randomUUID(),
  owner: crypto.randomUUID(),
  fileId: crypto.randomUUID(),
  version: 1,
  members: new Set<string>(),
  readChunk: vi.fn(async () => ({ iv: Buffer.alloc(12), ct: Buffer.alloc(17) })),
}));

vi.mock("@/lib/auth/session", () => ({
  requireSession: async () => ({ userId: fixture.reader }),
}));

// Use the real GET handler and its access filter. An omitted membership
// constraint would match the record even after revocation.
vi.mock("@/lib/db", () => ({
  default: Promise.resolve({
    db: () => ({
      collection: (name: string) => ({
        createIndex: vi.fn(),
        findOne: name === "chunks" ? fixture.readChunk : async (query: Record<string, unknown>) => {
          if (query._id !== fixture.fileId || query.version !== fixture.version) return null;
          const member = query["access.userId"];
          if (member !== undefined && !fixture.members.has(String(member))) return null;
          return { totalChunks: 1 };
        },
      }),
    }),
  }),
}));

it("denies a still signed-in reader the replacement chunks after revocation", async () => {
  const read = (version: number) => GET(new Request(
    "http://localhost/api/chunks?fileId="+fixture.fileId+"&index=0&version="+version,
  ));
  fixture.members.add(fixture.owner);
  fixture.members.add(fixture.reader);
  expect((await read(1)).status).toBe(200);
  expect(fixture.readChunk).toHaveBeenCalledTimes(1);

  fixture.members.delete(fixture.reader);
  fixture.version = 2;
  const denied = await read(2);
  expect(denied.status).toBe(403);
  expect(await denied.json()).toEqual({error:"Access unavailable"});
  expect((await read(1)).status).toBe(403);
  expect(fixture.readChunk).toHaveBeenCalledTimes(1);
});
