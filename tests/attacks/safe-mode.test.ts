import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { decodeB64, encodeB64 } from "@/lib/auth/browserBinary";
import { requestCode } from "@/lib/auth/certify";
import { openSession, type LoginResponse } from "@/lib/auth/openSession";
import { exportPublicKeyRaw, generateUserKeyPairs } from "@/lib/crypto/asymmetric";
import {
  clearSession,
  isSafeMode,
  lockPrivateKey,
  setSession,
  subscribeToSession,
  type LockedKey,
} from "@/lib/crypto/keystore";
import {
  downloadBlocked,
  errorText,
  listName,
  openFile,
  prepareVersion,
  revoke,
  share,
  signerStatus,
  upload,
  type Item,
} from "@/lib/files/client";

// A tampering server sends public keys at login that aren't the user's own.
let stored: Map<string, string>;
let fetcher: ReturnType<typeof vi.fn<(path: string, options: RequestInit) => Promise<Response>>>;
let chunks: { ct: string; iv: string }[];

beforeEach(() => {
  stored = new Map();
  chunks = [];
  vi.stubGlobal("localStorage", {
    get length() {
      return stored.size;
    },
    key: (index: number) => [...stored.keys()][index] ?? null,
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => void stored.set(key, value),
    removeItem: (key: string) => void stored.delete(key),
  });
  fetcher = vi.fn(async (_path: string, options: RequestInit) => {
    if (options.method !== "POST") return Response.json(chunks[0]);
    chunks.push(JSON.parse(String(options.body)));
    return Response.json({});
  });
  vi.stubGlobal("fetch", fetcher);
  vi.stubEnv("NEXT_PUBLIC_CA_URL", "");
});

afterEach(() => {
  clearSession();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

const packLocked = ({ iv, ct }: LockedKey) => ({ iv: encodeB64(iv), ct: encodeB64(ct) });

/** An account as registration leaves it, with the login response for it. */
async function newAccount(userId: string) {
  const { encKeyPair, signKeyPair } = await generateUserKeyPairs();
  const kek = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  const login: LoginResponse = {
    userId,
    encPublicKey: encodeB64(await exportPublicKeyRaw(encKeyPair.publicKey)),
    signPublicKey: encodeB64(await exportPublicKeyRaw(signKeyPair.publicKey)),
    encPrivateKey: packLocked(
      await lockPrivateKey(encKeyPair.privateKey, kek, { userId, type: "encPrivateKey" }),
    ),
    signPrivateKey: packLocked(
      await lockPrivateKey(signKeyPair.privateKey, kek, { userId, type: "signPrivateKey" }),
    ),
  };
  return { kek, login };
}

const KEY_FIELDS = ["encPublicKey", "signPublicKey"] as const;

describe("openSession", () => {
  it("opens a normal session when the keys match", async () => {
    const { kek, login } = await newAccount("alice");
    setSession(await openSession(login, kek));
    expect(isSafeMode()).toBe(false);
  });

  it.each(KEY_FIELDS)("replaces a substituted %s with the user's own", async (field) => {
    const { kek, login } = await newAccount("alice");
    const { login: attacker } = await newAccount("mallory");
    const session = await openSession({ ...login, [field]: attacker[field] }, kek);

    expect(session.safeMode).toBe(true);
    for (const key of KEY_FIELDS) {
      expect(encodeB64(await exportPublicKeyRaw(session[key]))).toBe(login[key]);
    }
    expect(session.encPrivateKey.extractable).toBe(false);
    expect(session.signPrivateKey.extractable).toBe(false);
  });

  it.each([
    ["too short", encodeB64(new Uint8Array(5))],
    ["all zeros", encodeB64(new Uint8Array(32))],
    ["not base64", "%%%"],
  ])("also enters safe mode for an unusable key: %s", async (_, encPublicKey) => {
    const { kek, login } = await newAccount("alice");
    const session = await openSession({ ...login, encPublicKey }, kek);
    expect(session.safeMode).toBe(true);
    expect(encodeB64(await exportPublicKeyRaw(session.encPublicKey))).toBe(login.encPublicKey);
  });

  it("still refuses a wrong password", async () => {
    const { login } = await newAccount("alice");
    const { kek: wrongKek } = await newAccount("alice");
    await expect(openSession(login, wrongKek)).rejects.toThrow();
  });
});

it("tells the banner when safe mode starts and ends", async () => {
  const { kek, login } = await newAccount("alice");
  const { login: attacker } = await newAccount("mallory");
  const seen: boolean[] = [];
  const unsubscribe = subscribeToSession(() => seen.push(isSafeMode()));
  setSession(await openSession({ ...login, signPublicKey: attacker.signPublicKey }, kek));
  clearSession();
  unsubscribe();
  setSession(await openSession(login, kek));
  expect(seen).toEqual([true, false]);
});

describe("in safe mode", () => {
  /** Alice uploads a file for herself and Bob, and signs in again. The server swaps the keys. */
  async function setup(reader: "alice" | "bob" = "alice") {
    const alice = await newAccount("alice");
    const bob = await newAccount("bob");
    const { login: attacker } = await newAccount("mallory");
    const aliceSession = await openSession(alice.login, alice.kek);
    const bobSession = await openSession(bob.login, bob.kek);

    setSession(aliceSession);
    const doc = await prepareVersion(new Blob(["sample"]), "file.txt", "file", 1, [
      aliceSession,
      bobSession,
    ]);
    const hash = await crypto.subtle.digest(
      "SHA-256",
      new Uint8Array([...decodeB64(chunks[0].iv), ...decodeB64(chunks[0].ct)]),
    );
    const me = reader === "alice" ? alice : bob;
    const swapped = {
      encPublicKey: attacker.encPublicKey,
      signPublicKey: attacker.signPublicKey,
    };
    // For the user's own file, the list shows the same fake keys as the login.
    const ownerKeys = reader === "alice" ? swapped : alice.login;
    const item: Item = {
      ...doc,
      hashes: [encodeB64(new Uint8Array(hash))],
      ownerId: "alice",
      ownerEmail: "alice@example.com",
      encPublicKey: ownerKeys.encPublicKey,
      signPublicKey: ownerKeys.signPublicKey,
      totalChunks: 1,
      changedAt: "",
      members: doc.access,
      wrapped: doc.access[reader === "alice" ? 0 : 1],
    };

    clearSession();
    setSession(await openSession({ ...me.login, ...swapped }, me.kek));
    expect(isSafeMode()).toBe(true);
    fetcher.mockClear();
    return { item, bobSession };
  }

  it("lists and opens the user's own files", async () => {
    const { item } = await setup();
    expect(await signerStatus(item)).toBe("trusted");
    expect(await listName(item)).toBe("file.txt");
    const { blob, filename } = await openFile(item);
    expect(filename).toBe("file.txt");
    expect(await blob.text()).toBe("sample");
  });

  it("refuses to upload, share or revoke, and sends nothing", async () => {
    const { item, bobSession } = await setup();
    const confirm = vi.fn(() => true);
    const refused = async (work: Promise<unknown>) => errorText(await work.catch((e) => e));

    expect(await refused(upload(new File(["new"], "new.txt")))).toBe(
      "Uploading is disabled in safe mode.",
    );
    const recipient = {
      userId: "bob",
      email: "bob@example.com",
      encPublicKey: bobSession.encPublicKey,
    } as Parameters<typeof share>[1];
    expect(await refused(share(item, recipient))).toBe("Sharing is disabled in safe mode.");
    expect(await refused(revoke(item, "bob", confirm))).toBe(
      "Removing access is disabled in safe mode.",
    );
    expect(confirm).not.toHaveBeenCalled();
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("keeps other people's files closed without pinning their key", async () => {
    const { item } = await setup("bob");
    const message = "Files from other people can't be opened in safe mode.";
    for (const read of [signerStatus, listName, openFile]) {
      expect(errorText(await read(item).catch((e) => e))).toBe(message);
    }
    expect(fetcher).not.toHaveBeenCalled();
    expect(stored.size).toBe(0);
    // Safe mode isn't proof of tampering with this file.
    expect(downloadBlocked("bob", item)).toBe(false);
  });

  it("doesn't ask the CA for a certificate", async () => {
    await setup();
    await expect(requestCode("alice@example.com")).rejects.toThrow("safe mode");
    expect(fetcher).not.toHaveBeenCalled();
  });
});
