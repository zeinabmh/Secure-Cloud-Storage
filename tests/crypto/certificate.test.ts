import { generateKeyPairSync } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  CERTIFICATE_LIFETIME_MS,
  certificateBytes as caBytes,
  issueCertificate,
} from "../../ca/src/lib/certificate";
import { encodeB64 } from "../../src/lib/auth/browserBinary";
import {
  caEnabled,
  certificateBytes,
  certificateStatus,
  isSignedByCa,
  type Certificate,
} from "../../src/lib/crypto/certificate";
import { contactLabel, contactStatus, pinKind, pinnedEmail } from "../../src/lib/crypto/contacts";
import { fingerprint } from "../../src/lib/crypto/fingerprint";
import { clearSession, setSession, type Session } from "../../src/lib/crypto/keystore";
import { signerStatus, type Item } from "../../src/lib/files/client";

// Certificates are issued with the CA's own code and checked with the main
// app's, so these tests also fail if the two formats drift apart.
function newCaKey() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    signingKey: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
    publicKey: Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url").toString("base64"),
  };
}
const ca = newCaKey();

const alice = {
  userId: "alice",
  email: "alice@example.com",
  encPublicKey: new Uint8Array(32).fill(1),
  signPublicKey: new Uint8Array(32).fill(2),
};
const otherKey = new Uint8Array(32).fill(3);
const YEAR = CERTIFICATE_LIFETIME_MS;

function issue(changes: Partial<typeof alice> = {}, issuedAt = Date.now(), key = ca.signingKey) {
  const { userId, email, encPublicKey, signPublicKey } = { ...alice, ...changes };
  return issueCertificate(
    {
      userId,
      email,
      encPublicKey: encodeB64(encPublicKey),
      signPublicKey: encodeB64(signPublicKey),
    },
    key,
    issuedAt,
  );
}

let stored: Map<string, string>;

beforeEach(() => {
  stored = new Map();
  vi.stubGlobal("localStorage", {
    get length() {
      return stored.size;
    },
    key: (index: number) => [...stored.keys()][index] ?? null,
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => void stored.set(key, value),
  });
  vi.stubEnv("NEXT_PUBLIC_CA_URL", "https://ca.example");
  vi.stubEnv("NEXT_PUBLIC_CA_PUBLIC_KEY", ca.publicKey);
  setSession({ userId: "bob" } as Session);
});

afterEach(() => {
  clearSession();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("both apps agree", () => {
  it("on the signed bytes", () => {
    const certificate = issue();
    expect(Buffer.from(certificateBytes(certificate))).toEqual(caBytes(certificate));
  });

});

describe("signature", () => {
  it("accepts the CA's signature", async () => {
    expect(await isSignedByCa(issue())).toBe(true);
  });

  it("rejects a certificate signed with another key", async () => {
    expect(await isSignedByCa(issue({}, Date.now(), newCaKey().signingKey))).toBe(false);
  });

  it.each([
    ["email", "mallory@example.com"],
    ["userId", "mallory"],
    ["encPublicKey", encodeB64(otherKey)],
    ["signPublicKey", encodeB64(otherKey)],
    ["issuedAt", 1],
    ["expiresAt", Number.MAX_SAFE_INTEGER],
  ])("rejects a certificate whose %s was edited", async (field, value) => {
    expect(await isSignedByCa({ ...issue(), [field]: value })).toBe(false);
  });

  it.each([{}, { signature: "%%%" }, { signature: 5 }])("treats garbage as unsigned: %j", async (bad) => {
    expect(await isSignedByCa(bad as unknown as Certificate)).toBe(false);
  });
});

describe("certificateStatus", () => {
  it("is valid until the moment it expires", () => {
    const certificate = issue({}, 0);
    expect(certificateStatus(certificate, alice, YEAR - 1)).toBe("valid");
    expect(certificateStatus(certificate, alice, YEAR)).toBe("expired");
  });
});

describe("first contact", () => {
  it("certifies a contact with a valid certificate", async () => {
    expect(await contactStatus({ ...alice, certificate: issue() })).toBe("trusted");
    expect(pinKind("alice")).toBe("certified");
    expect(contactLabel("certified")).toBe("Verified by CA");
  });

  it("normalizes the email before comparing it", async () => {
    await contactStatus({ ...alice, email: " Alice@Example.COM", certificate: issue() });
    expect(pinKind("alice")).toBe("certified");
  });

  it.each([
    ["missing", () => null],
    ["undefined", () => undefined],
    ["signed by someone else", () => issue({}, Date.now(), newCaKey().signingKey)],
    ["expired", () => issue({}, Date.now() - YEAR - 1)],
  ])("refuses a contact whose certificate is %s, and pins nothing", async (_, certificate) => {
    expect(await contactStatus({ ...alice, certificate: certificate() })).toBe("uncertified");
    expect(stored.size).toBe(0);
  });

  it("refuses a swapped key whose certificate was removed", async () => {
    const swapped = { ...alice, encPublicKey: otherKey, certificate: null };
    expect(await contactStatus(swapped)).toBe("uncertified");
    // Asking again doesn't help: the first try wasn't saved as "first use".
    expect(await contactStatus(swapped)).toBe("uncertified");
    expect(stored.size).toBe(0);
  });

  it.each([
    ["email", { email: "mallory@example.com" }],
    ["user ID", { userId: "mallory" }],
    ["encryption key", { encPublicKey: otherKey }],
    ["signing key", { signPublicKey: otherKey }],
  ])("refuses a real certificate for a different %s, even if expired", async (_, changes) => {
    for (const issuedAt of [Date.now(), Date.now() - YEAR - 1]) {
      expect(await contactStatus({ ...alice, certificate: issue(changes, issuedAt) })).toBe("changed");
    }
    expect(stored.size).toBe(0);
  });

  it("certifies nobody when no email is known", async () => {
    const contact = { ...alice, email: undefined, certificate: issue() };
    expect(await contactStatus(contact)).toBe("uncertified");
    expect(stored.size).toBe(0);
  });
});

describe("known contacts", () => {
  it("doesn't accept a pin made on first use while the CA was off", async () => {
    vi.stubEnv("NEXT_PUBLIC_CA_URL", "");
    expect(await contactStatus(alice)).toBe("trusted");
    vi.stubEnv("NEXT_PUBLIC_CA_URL", "https://ca.example");
    expect(await contactStatus(alice)).toBe("uncertified");

    expect(await contactStatus({ ...alice, certificate: issue() })).toBe("trusted");
    expect(pinKind("alice")).toBe("certified");
    expect(pinnedEmail("alice")).toBe(alice.email);
  });

  it.each([
    ["removed", () => null],
    ["replaced by a forged one", () => issue({}, Date.now(), newCaKey().signingKey)],
  ])("blocks a certified contact whose certificate is later %s", async (_, certificate) => {
    await contactStatus({ ...alice, certificate: issue() });
    expect(await contactStatus({ ...alice, certificate: certificate() })).toBe("changed");
    // Not for good: the real certificate still works.
    expect(await contactStatus({ ...alice, certificate: issue() })).toBe("trusted");
  });

  it("asks a certified contact to renew an expired certificate, without blocking them", async () => {
    await contactStatus({ ...alice, certificate: issue() });
    const expired = issue({}, Date.now() - YEAR - 1);
    expect(await contactStatus({ ...alice, certificate: expired })).toBe("uncertified");
    expect(await contactStatus({ ...alice, certificate: issue() })).toBe("trusted");
  });

  it("never lets a certificate override a pinned key", async () => {
    await contactStatus({ ...alice, certificate: issue() });
    const swapped = { ...alice, encPublicKey: otherKey };
    const certificate = issue({ encPublicKey: otherKey });
    expect(await contactStatus({ ...swapped, certificate })).toBe("changed");
    expect(await contactStatus({ ...alice, certificate: issue() })).toBe("trusted");
  });

  it("never lets a certificate reuse a pinned email for a new user", async () => {
    await contactStatus({ ...alice, certificate: issue() });
    const impostor = { ...alice, userId: "mallory", encPublicKey: otherKey };
    expect(await contactStatus({ ...impostor, certificate: issue(impostor) })).toBe("changed");
  });

  it("compares the certificate with the pinned email, not the server's", async () => {
    await contactStatus({ ...alice, certificate: issue() });
    const renamed = { ...alice, email: "mallory@example.com" };
    expect(await contactStatus({ ...renamed, certificate: issue(renamed) })).toBe("changed");
  });

  describe("pinned by an older version, after a fingerprint comparison", () => {
    const pinOld = async (extra = {}) =>
      stored.set(
        "contact-v1:bob:alice",
        JSON.stringify({
          email: alice.email,
          fingerprint: await fingerprint(alice.encPublicKey, alice.signPublicKey),
          kind: "verified",
          ...extra,
        }),
      );

    it("are refused without a certificate, and accepted with one", async () => {
      await pinOld();
      expect(await contactStatus(alice)).toBe("uncertified");
      expect(await contactStatus({ ...alice, certificate: issue() })).toBe("trusted");
      expect(pinKind("alice")).toBe("certified");
    });

    it("still count as changed if their certificate was seen and is now missing", async () => {
      await pinOld({ wasCertified: true });
      expect(await contactStatus(alice)).toBe("changed");
    });
  });
});

describe("file owners", () => {
  const item = (ownerCertificate: Certificate | null) =>
    ({
      ownerId: alice.userId,
      ownerEmail: alice.email,
      encPublicKey: encodeB64(alice.encPublicKey),
      signPublicKey: encodeB64(alice.signPublicKey),
      ownerCertificate,
    }) as Item;

  it("are checked with their certificate", async () => {
    expect(await signerStatus(item(issue({ signPublicKey: otherKey })))).toBe("changed");
    expect(await signerStatus(item(issue()))).toBe("trusted");
    expect(pinKind("alice")).toBe("certified");
  });
});

describe("CA turned off", () => {
  it.each(["NEXT_PUBLIC_CA_URL", "NEXT_PUBLIC_CA_PUBLIC_KEY"])("ignores certificates without %s", async (name) => {
    vi.stubEnv(name, "");
    expect(caEnabled()).toBe(false);
    expect(await contactStatus({ ...alice, certificate: issue({ encPublicKey: otherKey }) })).toBe("trusted");
    expect(pinKind("alice")).toBe("first-use");
    expect(contactLabel("first-use")).toBe("Known contact");
  });

  it("pins exactly what it pinned before the CA existed", async () => {
    vi.stubEnv("NEXT_PUBLIC_CA_URL", "");
    await contactStatus({ ...alice, certificate: issue() });
    const { encPublicKey, signPublicKey, email } = alice;
    expect(JSON.parse(stored.get("contact-v1:bob:alice")!)).toEqual({
      email,
      fingerprint: await fingerprint(encPublicKey, signPublicKey),
      kind: "first-use",
    });
    expect(await contactStatus({ ...alice, encPublicKey: otherKey })).toBe("changed");
  });

  it("treats earlier certified contacts as first use", async () => {
    await contactStatus({ ...alice, certificate: issue() });
    vi.stubEnv("NEXT_PUBLIC_CA_URL", "");
    expect(await contactStatus({ ...alice, certificate: null })).toBe("trusted");
    expect(pinKind("alice")).toBe("first-use");
  });
});
