import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { decodeB64, encodeB64 } from "@/lib/auth/browserBinary";
import { exportPublicKeyRaw, generateUserKeyPairs } from "@/lib/crypto/asymmetric";
import { contactStatus } from "@/lib/crypto/contacts";
import { clearSession, setSession } from "@/lib/crypto/keystore";
import { buildSignedData, verifyFile } from "@/lib/crypto/signature";
import { decryptFile } from "@/lib/crypto/symmetric";
import { unwrapFileKey } from "@/lib/crypto/wrap";
import {
  errorText,
  prepareVersion,
  revoke,
  upload,
  type Item,
  type Progress,
} from "@/lib/files/client";

const MB = 1024 * 1024;
type Part = { iv: string; ct: string };
type Sent = { method: string; path: string; body: Part & { index: number; uploadId: string } };

let sent: Sent[];
let respond: (request: Sent) => Response;

const chunksSent = () => sent.filter((r) => r.method === "POST" && r.path === "/api/chunks");
const cleanups = () => sent.filter((r) => r.method === "DELETE" && r.path === "/api/chunks");
const published = () => sent.filter((r) => r.path === "/api/files" || r.path === "/api/revoke");

async function user() {
  const { encKeyPair, signKeyPair } = await generateUserKeyPairs();
  return {
    userId: crypto.randomUUID(),
    encPublicKey: encKeyPair.publicKey,
    encPrivateKey: encKeyPair.privateKey,
    signPublicKey: signKeyPair.publicKey,
    signPrivateKey: signKeyPair.privateKey,
  };
}

/** A file whose bytes differ per chunk, so a mix-up would be noticed. */
function testFile(size: number) {
  return new File([Uint8Array.from({ length: size }, (_, i) => (i / 1000) % 251)], "test.bin");
}

let me: Awaited<ReturnType<typeof user>>;

beforeEach(async () => {
  sent = [];
  respond = () => Response.json({ ok: true });
  vi.stubGlobal("fetch", async (path: string, options: RequestInit) => {
    const request = {
      method: String(options.method),
      path,
      body: options.body ? JSON.parse(String(options.body)) : {},
    };
    sent.push(request);
    return respond(request);
  });
  const stored = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => void stored.set(key, value),
  });
  me = await user();
  setSession(me);
});

afterEach(() => {
  clearSession();
  vi.unstubAllGlobals();
});

it("reports each uploaded chunk, then signing, then done", async () => {
  const steps: string[] = [];
  await upload(testFile(2 * MB + 5), ({ step, done, total }) => {
    steps.push(`${step} ${done}/${total}`);
    // Counted only once the server has the chunk.
    expect(chunksSent()).toHaveLength(done);
    expect(published()).toHaveLength(step === "done" ? 1 : 0);
  });
  expect(steps).toEqual([
    "upload 0/3",
    "upload 1/3",
    "upload 2/3",
    "upload 3/3",
    "sign 3/3",
    "done 3/3",
  ]);
  expect(cleanups()).toHaveLength(0);
});

it("still signs exactly the chunks it uploaded", async () => {
  const file = testFile(MB + 5);
  await upload(file);
  const doc = published()[0].body as unknown as Awaited<ReturnType<typeof prepareVersion>>;
  const unpack = (p: Part) => ({ iv: decodeB64(p.iv), ct: decodeB64(p.ct) });
  const chunks = chunksSent().map((r) => unpack(r.body));
  expect(chunksSent().map((r) => r.body.index)).toEqual([0, 1]);

  const data = await buildSignedData(chunks, doc.fileId, 1, me.userId, unpack(doc.encName));
  expect(await verifyFile(me.signPublicKey, decodeB64(doc.signature), data)).toBe(true);

  const { iv, wrappedKey, ephPub } = doc.access[0];
  const key = await unwrapFileKey(
    { iv: decodeB64(iv), wrappedKey: decodeB64(wrappedKey), ephPub: decodeB64(ephPub) },
    me.encPrivateKey,
    me.encPublicKey,
    { fileId: doc.fileId, version: 1, userId: me.userId },
  );
  const plain = Buffer.from(await (await decryptFile(key, chunks, doc.fileId, 1)).arrayBuffer());
  expect(plain.equals(Buffer.from(await file.arrayBuffer()))).toBe(true);
});

it.each([1, 3])("cancelling after chunk %i of 3 cleans up and never publishes", async (after) => {
  const controller = new AbortController();
  const steps: Progress["step"][] = [];
  const error = await upload(
    testFile(2 * MB + 5),
    ({ step, done }) => {
      steps.push(step);
      if (done === after) controller.abort();
    },
    controller.signal,
  ).catch((e) => e);

  expect(errorText(error)).toBe("Upload cancelled.");
  expect(chunksSent()).toHaveLength(after);
  expect(cleanups()).toHaveLength(1);
  expect(cleanups()[0].body).toEqual({ uploadId: chunksSent()[0].body.uploadId });
  // Last, so no chunk can arrive after the cleanup.
  expect(sent.at(-1)).toBe(cleanups()[0]);
  expect(published()).toHaveLength(0);
  expect(steps).not.toContain("sign");
});

it("cleans up after a failed chunk and keeps the usual error", async () => {
  respond = ({ method, body }) =>
    method === "POST" && body.index === 1
      ? new Response(null, { status: 503 })
      : Response.json({ ok: true });
  const error = await upload(testFile(2 * MB + 5)).catch((e) => e);
  expect(errorText(error)).toBe("Service unavailable. Try again later.");
  expect(chunksSent()).toHaveLength(2);
  expect(cleanups()).toHaveLength(1);
  expect(published()).toHaveLength(0);
});

it("doesn't sign for another account if the session changes during the last chunk", async () => {
  const someoneElse = await user();
  respond = () => {
    setSession(someoneElse);
    return Response.json({ ok: true });
  };
  await expect(upload(testFile(5))).rejects.toThrow("Session changed");
  expect(published()).toHaveLength(0);
  expect(cleanups()).toHaveLength(1);
});

it("sends no chunks when a revoke finds a changed key", async () => {
  const [removed, remaining] = await Promise.all([user(), user()]);
  const keys = async (u: typeof me) => ({
    encPublicKey: encodeB64(await exportPublicKeyRaw(u.encPublicKey)),
    signPublicKey: encodeB64(await exportPublicKeyRaw(u.signPublicKey)),
  });
  const known = await keys(remaining);
  const email = "remaining@example.invalid";
  await contactStatus({
    userId: remaining.userId,
    email,
    encPublicKey: decodeB64(known.encPublicKey),
    signPublicKey: decodeB64(known.signPublicKey),
  });

  const doc = await prepareVersion(testFile(5), "test.bin", "file", 1, [me, removed, remaining]);
  const [original] = chunksSent();
  // Downloads work, so only the key check can stop the revoke.
  respond = ({ method }) => Response.json(method === "GET" ? original.body : { ok: true });
  const mine = await keys(me);
  const item = (account: typeof known): Item => ({
    ...doc,
    ...mine,
    ownerId: me.userId,
    ownerEmail: "",
    totalChunks: 1,
    changedAt: "",
    wrapped: doc.access[0],
    members: doc.access.map((g) =>
      g.userId === remaining.userId ? { ...g, account: { email, ...account } } : g,
    ),
  });

  sent = [];
  const { signPublicKey } = await keys(await user());
  const error = await revoke(item({ ...known, signPublicKey }), removed.userId).catch((e) => e);
  expect(errorText(error)).toBe("Nothing was changed and no access was removed.");
  expect(chunksSent()).toHaveLength(0);
  expect(sent).toEqual([]);

  // The same revoke with the pinned key does upload, so the setup isn't what stopped it.
  await revoke(item(known), removed.userId);
  expect(chunksSent()).toHaveLength(1);
  expect(published()).toHaveLength(1);
});
