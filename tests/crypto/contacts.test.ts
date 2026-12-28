import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { contactStatus, pinContact, pinnedEmail } from "../../src/lib/crypto/contacts";
import { fingerprint } from "../../src/lib/crypto/fingerprint";
import { clearSession, setSession, type Session } from "../../src/lib/crypto/keystore";

const alice = {
  userId: "alice",
  encPublicKey: new Uint8Array(32).fill(1),
  signPublicKey: new Uint8Array(32).fill(2),
};
const otherKey = new Uint8Array(32).fill(3);

let stored: Map<string, string>;

// Only the user ID matters here, so the keys are left out.
function signInAs(userId: string) {
  setSession({ userId } as Session);
}

async function pinAlice() {
  pinContact({
    userId: alice.userId,
    email: "alice@example.com",
    fingerprint: await fingerprint(alice.encPublicKey, alice.signPublicKey),
  });
}

beforeEach(() => {
  stored = new Map();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => void stored.set(key, value),
  });
  signInAs("bob");
});

afterEach(() => {
  clearSession();
  vi.unstubAllGlobals();
});

describe("contactStatus", () => {
  it("is unverified until the contact is pinned, then trusted", async () => {
    expect(await contactStatus(alice)).toBe("unverified");
    // Asking must not pin anyone by itself.
    expect(await contactStatus(alice)).toBe("unverified");
    await pinAlice();
    expect(await contactStatus(alice)).toBe("trusted");
  });

  it.each(["encPublicKey", "signPublicKey"] as const)(
    "is changed when a pinned contact's %s is replaced",
    async (field) => {
      await pinAlice();
      expect(await contactStatus({ ...alice, [field]: otherKey })).toBe("changed");
    },
  );

  it("doesn't carry a pin over to another contact with the same keys", async () => {
    await pinAlice();
    expect(await contactStatus({ ...alice, userId: "mallory" })).toBe("unverified");
  });

  it("doesn't share pins between accounts in the same browser", async () => {
    await pinAlice();
    signInAs("carol");
    expect(await contactStatus(alice)).toBe("unverified");
    expect(pinnedEmail(alice.userId)).toBeNull();
  });

  it("trusts the signed-in user's own ID", async () => {
    signInAs(alice.userId);
    expect(await contactStatus(alice)).toBe("trusted");
  });

  it.each(["not json", "null", "{}", '{"email":"alice@example.com"}', '{"email":1,"fingerprint":2}'])(
    "treats a damaged pin as unverified: %s",
    async (damaged) => {
      await pinAlice();
      for (const key of stored.keys()) stored.set(key, damaged);
      expect(await contactStatus(alice)).toBe("unverified");
      expect(pinnedEmail(alice.userId)).toBeNull();
    },
  );

  it("is unverified when storage can't be read", async () => {
    await pinAlice();
    vi.stubGlobal("localStorage", {
      getItem: () => {
        throw new Error("denied");
      },
    });
    expect(await contactStatus(alice)).toBe("unverified");
    expect(pinnedEmail(alice.userId)).toBeNull();
  });

  it("rejects keys of the wrong length", async () => {
    await expect(
      contactStatus({ ...alice, signPublicKey: new Uint8Array(31) }),
    ).rejects.toThrow();
  });

  it("throws when nobody is signed in", async () => {
    clearSession();
    await expect(contactStatus(alice)).rejects.toThrow("No active session");
  });
});

describe("pinContact", () => {
  it("refuses to replace a different fingerprint and keeps the original", async () => {
    await pinAlice();
    const fake = await fingerprint(otherKey, otherKey);
    expect(() =>
      pinContact({ userId: alice.userId, email: "alice@example.com", fingerprint: fake }),
    ).toThrow("Contact key changed");
    expect(await contactStatus(alice)).toBe("trusted");
  });

  it("can pin the same fingerprint again", async () => {
    await pinAlice();
    await pinAlice();
    expect(await contactStatus(alice)).toBe("trusted");
  });

  it("throws when the pin can't be saved", async () => {
    vi.stubGlobal("localStorage", {
      getItem: () => null,
      setItem: () => {
        throw new Error("quota");
      },
    });
    await expect(pinAlice()).rejects.toThrow("quota");
  });
});

describe("pinnedEmail", () => {
  it("returns the compared email, normalized like the server's", async () => {
    expect(pinnedEmail(alice.userId)).toBeNull();
    pinContact({ userId: alice.userId, email: " Alice@Example.com ", fingerprint: "F" });
    expect(pinnedEmail(alice.userId)).toBe("alice@example.com");
  });
});
