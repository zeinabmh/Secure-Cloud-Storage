import { generateKeyPairSync } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { issueCertificate } from "../../ca/src/lib/certificate";
import { decodeB64, encodeB64 } from "@/lib/auth/browserBinary";
import { exportPublicKeyRaw, generateUserKeyPairs } from "@/lib/crypto/asymmetric";
import { contactStatus } from "@/lib/crypto/contacts";
import { clearSession, setSession } from "@/lib/crypto/keystore";
import {
  downloadBlocked,
  errorText,
  listName,
  openFile,
  prepareVersion,
  revoke,
  signerStatus,
  type Item,
} from "@/lib/files/client";

// Opening files and revoking access while the simulated CA is on.
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const signingKey = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64");
const caPublicKey = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");

beforeEach(() => {
  const stored = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    get length() {
      return stored.size;
    },
    key: (index: number) => [...stored.keys()][index] ?? null,
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => void stored.set(key, value),
  });
  vi.stubEnv("NEXT_PUBLIC_CA_URL", "https://ca.example");
  vi.stubEnv("NEXT_PUBLIC_CA_PUBLIC_KEY", caPublicKey.toString("base64"));
});

afterEach(() => {
  clearSession();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

async function newUser(name: string) {
  const { encKeyPair, signKeyPair } = await generateUserKeyPairs();
  const session = {
    userId: name,
    encPublicKey: encKeyPair.publicKey,
    encPrivateKey: encKeyPair.privateKey,
    signPublicKey: signKeyPair.publicKey,
    signPrivateKey: signKeyPair.privateKey,
  };
  // What the server says about this user.
  const account = {
    email: `${name}@example.com`,
    encPublicKey: encodeB64(await exportPublicKeyRaw(session.encPublicKey)),
    signPublicKey: encodeB64(await exportPublicKeyRaw(session.signPublicKey)),
  };
  return {
    session,
    account,
    certificate: issueCertificate({ userId: name, ...account }, signingKey, Date.now()),
  };
}

/** A file by Alice that Bob, Carol, Dave and Erin can read. Alice is signed in. */
async function sharedFile() {
  const users = await Promise.all(["alice", "bob", "carol", "dave", "erin"].map(newUser));
  const [alice, bob, carol, dave, erin] = users;
  const chunks: { ct: string; iv: string }[] = [];
  const fetcher = vi.fn(async (_: string, options: RequestInit) => {
    if (options.method !== "POST") return Response.json(chunks[0]);
    chunks.push(JSON.parse(String(options.body)));
    return Response.json({});
  });
  vi.stubGlobal("fetch", fetcher);
  setSession(alice.session);
  const doc = await prepareVersion(new Blob(["sample"]), "file.txt", "file", 1, users.map((user) => user.session));
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new Uint8Array([...decodeB64(chunks[0].iv), ...decodeB64(chunks[0].ct)]),
  );
  fetcher.mockClear();
  const item = (reader: 0 | 1, ownerCertificate: Item["ownerCertificate"] = null): Item => ({
    ...doc,
    hashes: [encodeB64(new Uint8Array(hash))],
    ownerId: "alice",
    ownerEmail: alice.account.email,
    encPublicKey: alice.account.encPublicKey,
    signPublicKey: alice.account.signPublicKey,
    ownerCertificate,
    totalChunks: 1,
    changedAt: "",
    members: [],
    wrapped: doc.access[reader],
  });
  return { alice, bob, carol, dave, erin, doc, item, fetcher };
}

it("keeps an uncertified signer's file closed until they have a certificate", async () => {
  const { alice, bob, item, fetcher } = await sharedFile();
  setSession(bob.session);
  const file = item(1);
  expect(await signerStatus(file)).toBe("uncertified");
  await expect(listName(file)).rejects.toThrow();
  const error = await openFile(file).catch((e) => e);
  expect(errorText(error)).toBe("Not certified: this person hasn't verified their email yet.");
  expect(fetcher).not.toHaveBeenCalled();
  // A missing certificate isn't tampering, so the file isn't remembered as Blocked.
  expect(downloadBlocked("bob", file)).toBe(false);

  const certified = item(1, alice.certificate);
  expect(await listName(certified)).toBe("file.txt");
  expect(await (await openFile(certified)).blob.text()).toBe("sample");
});

it("opens a certified signer's file, and closes it if the certificate disappears", async () => {
  const { alice, bob, item, fetcher } = await sharedFile();
  setSession(bob.session);
  expect(await (await openFile(item(1, alice.certificate))).blob.text()).toBe("sample");
  fetcher.mockClear();
  expect(await signerStatus(item(1))).toBe("changed");
  await expect(openFile(item(1))).rejects.toThrow();
  expect(fetcher).not.toHaveBeenCalled();
});

describe("revoking Bob", () => {
  type Shared = Awaited<ReturnType<typeof sharedFile>>;

  /** Alice's own view of the file. The server sends certificates only for `certified`. */
  function ownItem(shared: Shared, certified: string[]): Item {
    const accounts = new Map(
      [shared.bob, shared.carol, shared.dave, shared.erin].map((user) => [user.session.userId, user]),
    );
    return {
      ...shared.item(0),
      members: shared.doc.access.map((grant) => {
        const user = accounts.get(grant.userId);
        if (!user) return grant;
        const certificate = certified.includes(grant.userId) ? user.certificate : null;
        return { ...grant, account: { ...user.account, certificate } };
      }),
    };
  }

  /** What was sent to /api/revoke, or undefined. */
  function sentRevoke({ fetcher }: Shared) {
    const call = fetcher.mock.calls.find(([path]) => path === "/api/revoke");
    if (!call) return undefined;
    const body: { removed: string[]; access: { userId: string }[] } = JSON.parse(String(call[1].body));
    return { removed: body.removed, access: body.access.map((grant) => grant.userId) };
  }

  /** Alice shared with everyone while the CA was off, so their emails are pinned. */
  async function pinEveryone({ bob, carol, dave, erin }: Shared) {
    vi.stubEnv("NEXT_PUBLIC_CA_URL", "");
    for (const { session, account } of [bob, carol, dave, erin]) {
      await contactStatus({
        userId: session.userId,
        email: account.email,
        encPublicKey: decodeB64(account.encPublicKey),
        signPublicKey: decodeB64(account.signPublicKey),
      });
    }
    vi.stubEnv("NEXT_PUBLIC_CA_URL", "https://ca.example");
  }

  it("also removes two uncertified members once confirmed", async () => {
    const shared = await sharedFile();
    await pinEveryone(shared);
    const confirm = vi.fn(() => true);
    const gone = await revoke(ownItem(shared, ["erin"]), "bob", confirm);
    expect(confirm).toHaveBeenCalledExactlyOnceWith(["carol@example.com", "dave@example.com"]);
    expect(gone).toEqual(["bob", "carol", "dave"]);
    expect(sentRevoke(shared)).toEqual({ removed: gone, access: ["alice", "erin"] });
  });

  it.each([
    ["the owner cancels", () => false],
    ["the owner cancels in a dialog that answers later", () => Promise.resolve(false)],
    ["nobody was asked", undefined],
  ])("sends nothing if %s", async (_, confirm) => {
    const shared = await sharedFile();
    const error = await revoke(ownItem(shared, ["erin"]), "bob", confirm).catch((e) => e);
    expect(errorText(error)).toBe("Nothing was changed and no access was removed.");
    expect(shared.fetcher).not.toHaveBeenCalled();
  });

  it("keeps everyone who is certified", async () => {
    const shared = await sharedFile();
    const confirm = vi.fn(() => true);
    await revoke(ownItem(shared, ["carol", "dave", "erin"]), "bob", confirm);
    expect(confirm).toHaveBeenCalledExactlyOnceWith([]);
    expect(sentRevoke(shared)).toEqual({ removed: ["bob"], access: ["alice", "carol", "dave", "erin"] });
  });

  it("also removes a member whose certificate was seen and is now missing", async () => {
    const shared = await sharedFile();
    const everyone = ["carol", "dave", "erin"];
    for (const id of everyone) {
      const { account, certificate } = shared[id as "carol"];
      const keys = {
        encPublicKey: decodeB64(account.encPublicKey),
        signPublicKey: decodeB64(account.signPublicKey),
      };
      await contactStatus({ userId: id, email: account.email, ...keys, certificate });
    }
    const confirm = vi.fn(() => true);
    await revoke(ownItem(shared, ["dave", "erin"]), "bob", confirm);
    expect(confirm).toHaveBeenCalledExactlyOnceWith(["carol@example.com"]);
    expect(sentRevoke(shared)?.access).toEqual(["alice", "dave", "erin"]);
  });
});
