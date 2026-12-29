import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  contactStatus,
  normalizeEmail,
  pinContact,
  pinKind,
  pinnedEmail,
} from "../../src/lib/crypto/contacts";
import { fingerprint } from "../../src/lib/crypto/fingerprint";
import { clearSession, setSession, type Session } from "../../src/lib/crypto/keystore";

const alice = {
  userId: "alice",
  email: "alice@example.com",
  encPublicKey: new Uint8Array(32).fill(1),
  signPublicKey: new Uint8Array(32).fill(2),
};
const otherKey = new Uint8Array(32).fill(3);
const ALICE_SLOT = "contact-v1:bob:alice";

let stored: Map<string, string>;

// Only the user ID matters here, so the keys are left out.
function signInAs(userId: string) {
  setSession({ userId } as Session);
}

const aliceFingerprint = () => fingerprint(alice.encPublicKey, alice.signPublicKey);

/** What the dialogs do once the user says the fingerprints match. */
async function verifyAlice() {
  pinContact({
    userId: alice.userId,
    email: alice.email,
    fingerprint: await aliceFingerprint(),
  });
}

beforeEach(() => {
  stored = new Map();
  vi.stubGlobal("localStorage", {
    get length() {
      return stored.size;
    },
    key: (index: number) => [...stored.keys()][index] ?? null,
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => void stored.set(key, value),
    clear: () => stored.clear(),
  });
  signInAs("bob");
});

afterEach(() => {
  clearSession();
  vi.unstubAllGlobals();
});

describe("first use", () => {
  it("pins a new contact automatically and trusts them", async () => {
    expect(pinKind(alice.userId)).toBeNull();
    expect(await contactStatus(alice)).toBe("trusted");
    expect(pinKind(alice.userId)).toBe("first-use");
    expect(pinnedEmail(alice.userId)).toBe("alice@example.com");
  });

  it("trusts the same keys later without changing the pin", async () => {
    await contactStatus(alice);
    const before = stored.get(ALICE_SLOT);
    expect(await contactStatus(alice)).toBe("trusted");
    expect(stored.get(ALICE_SLOT)).toBe(before);
  });

  it("lets only one of two parallel first uses with different keys win", async () => {
    const results = await Promise.all([
      contactStatus(alice),
      contactStatus({ ...alice, signPublicKey: otherKey }),
    ]);
    expect(results.sort()).toEqual(["changed", "trusted"]);
  });

  it("trusts the signed-in user's own ID without pinning it", async () => {
    signInAs(alice.userId);
    expect(await contactStatus(alice)).toBe("trusted");
    expect(stored.size).toBe(0);
  });

  it("keeps pins separate per signed-in user", async () => {
    await contactStatus(alice);
    signInAs("carol");
    expect(pinKind(alice.userId)).toBeNull();
    expect(pinnedEmail(alice.userId)).toBeNull();
    // Carol's first use is her own, so other keys (or IDs) aren't "changed" for her.
    expect(await contactStatus({ ...alice, userId: "alice2", encPublicKey: otherKey })).toBe(
      "trusted",
    );
    signInAs("bob");
    expect(await contactStatus(alice)).toBe("trusted");
  });
});

describe("changed keys", () => {
  it.each([
    ["first-use", "encPublicKey"],
    ["first-use", "signPublicKey"],
    ["verified", "encPublicKey"],
    ["verified", "signPublicKey"],
  ] as const)("blocks a %s contact whose %s is replaced, every time", async (kind, field) => {
    await contactStatus(alice);
    if (kind === "verified") await verifyAlice();
    const before = stored.get(ALICE_SLOT);

    const changed = { ...alice, [field]: otherKey };
    expect(await contactStatus(changed)).toBe("changed");
    expect(await contactStatus(changed)).toBe("changed");
    expect(stored.get(ALICE_SLOT)).toBe(before);
    expect(await contactStatus(alice)).toBe("trusted");
  });

  it("can't be accepted by verifying the new key", async () => {
    await contactStatus(alice);
    const fake = await fingerprint(otherKey, otherKey);
    expect(() => pinContact({ ...alice, fingerprint: fake })).toThrow("Contact key changed");
    expect(pinKind(alice.userId)).toBe("first-use");
    expect(await contactStatus(alice)).toBe("trusted");
  });
});

describe("a known email under a new user ID", () => {
  const impostor = {
    userId: "mallory",
    encPublicKey: otherKey,
    signPublicKey: otherKey,
  };

  it.each(["alice@example.com", " Alice@Example.COM "])("is changed: %s", async (email) => {
    await contactStatus(alice);
    expect(await contactStatus({ ...impostor, email })).toBe("changed");
    expect(pinKind(impostor.userId)).toBeNull();
  });

  it("is also caught when the pinned email was written differently", async () => {
    await contactStatus({ ...alice, email: " ALICE@example.com" });
    expect(await contactStatus({ ...impostor, email: "alice@example.com" })).toBe("changed");
  });

  it("is caught when a pin without an email learns it later", async () => {
    await contactStatus(alice);
    expect(await contactStatus(impostor)).toBe("trusted");
    expect(await contactStatus({ ...impostor, email: alice.email })).toBe("changed");
    expect(pinnedEmail(impostor.userId)).toBeNull();
  });

  it("doesn't affect contacts with other emails", async () => {
    await contactStatus(alice);
    expect(await contactStatus({ ...impostor, email: "mallory@example.com" })).toBe("trusted");
  });
});

describe("verification", () => {
  it("upgrades a first-use pin", async () => {
    await contactStatus(alice);
    await verifyAlice();
    expect(pinKind(alice.userId)).toBe("verified");
    expect(await contactStatus(alice)).toBe("trusted");
  });

  it("is never downgraded by later use", async () => {
    await verifyAlice();
    await contactStatus(alice);
    await contactStatus({ ...alice, email: "other@example.com" });
    expect(pinKind(alice.userId)).toBe("verified");
  });

  it("counts pins from before kinds existed as verified", async () => {
    stored.set(
      ALICE_SLOT,
      JSON.stringify({ email: alice.email, fingerprint: await aliceFingerprint() }),
    );
    expect(await contactStatus(alice)).toBe("trusted");
    expect(pinKind(alice.userId)).toBe("verified");
  });

  it("shows an unknown kind as first-use", async () => {
    stored.set(
      ALICE_SLOT,
      JSON.stringify({ email: alice.email, fingerprint: await aliceFingerprint(), kind: "x" }),
    );
    expect(pinKind(alice.userId)).toBe("first-use");
  });
});

describe("damaged pins and storage", () => {
  it.each(["not json", "null", "{}", '{"email":"alice@example.com"}', '{"email":1,"fingerprint":"F"}'])(
    "blocks the contact for good, until site data is cleared: %s",
    async (damaged) => {
      stored.set(ALICE_SLOT, damaged);
      expect(await contactStatus(alice)).toBe("changed");
      await expect(verifyAlice()).rejects.toThrow("Contact key changed");
      expect(await contactStatus(alice)).toBe("changed");
      expect(stored.get(ALICE_SLOT)).toBe(damaged);
      expect(pinKind(alice.userId)).toBeNull();
      expect(pinnedEmail(alice.userId)).toBeNull();

      localStorage.clear();
      expect(await contactStatus(alice)).toBe("trusted");
      expect(pinKind(alice.userId)).toBe("first-use");
    },
  );

  it("doesn't trust anyone when storage can't be read", async () => {
    vi.stubGlobal("localStorage", {
      getItem: () => {
        throw new Error("denied");
      },
    });
    await expect(contactStatus(alice)).rejects.toThrow("denied");
    expect(pinKind(alice.userId)).toBeNull();
    expect(pinnedEmail(alice.userId)).toBeNull();
  });

  it("doesn't trust a new contact whose pin can't be saved", async () => {
    vi.stubGlobal("localStorage", {
      length: 0,
      getItem: () => null,
      setItem: () => {
        throw new Error("quota");
      },
    });
    await expect(contactStatus(alice)).rejects.toThrow("quota");
    await expect(verifyAlice()).rejects.toThrow("quota");
  });
});

describe("input checks", () => {
  it("rejects keys of the wrong length without pinning", async () => {
    await expect(
      contactStatus({ ...alice, signPublicKey: new Uint8Array(31) }),
    ).rejects.toThrow();
    expect(stored.size).toBe(0);
  });

  it("throws when nobody is signed in", async () => {
    clearSession();
    await expect(contactStatus(alice)).rejects.toThrow("No active session");
  });

  it("normalizes emails like the server does", () => {
    expect(normalizeEmail(" Alice@Example.com ")).toBe("alice@example.com");
  });
});
