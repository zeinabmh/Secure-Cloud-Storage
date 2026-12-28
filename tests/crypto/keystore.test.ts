import { describe, expect, it } from "vitest";
import { generateUserKeyPairs } from "../../src/lib/crypto/asymmetric";
import { deriveKeys, generateSalt } from "../../src/lib/crypto/kdf";
import {
  assertKeyPairsMatch,
  lockPrivateKey,
  relockPrivateKey,
  unlockPrivateKey,
} from "../../src/lib/crypto/keystore";

// A fresh kek derived the "real" way (through Argon2id + HKDF), rather than
// a fake/random AES key — exercises the actual lock/unlock path end to end.
async function makeKek(password = "test password") {
  const { kek } = await deriveKeys(password, generateSalt());
  return kek;
}

describe("keystore", () => {
  it("lock then unlock round-trips to a usable Ed25519 private key", async () => {
    const { signKeyPair } = await generateUserKeyPairs();
    const kek = await makeKek();
    const context = { userId: "user-1", type: "signPrivateKey" };

    const locked = await lockPrivateKey(signKeyPair.privateKey, kek, context);
    const unlocked = await unlockPrivateKey(locked, kek, context, "Ed25519", ["sign"]);

    // Must come back non-extractable, per CLAUDE.md's rule for session keys.
    expect(unlocked.extractable).toBe(false);

    // Prove the unlocked key actually works: sign with it, verify against
    // the original (never-locked) public key.
    const message = new TextEncoder().encode("message to sign");
    const signature = await crypto.subtle.sign("Ed25519", unlocked, message);
    const ok = await crypto.subtle.verify("Ed25519", signKeyPair.publicKey, signature, message);
    expect(ok).toBe(true);
  });

  it("fails to unlock with the wrong kek", async () => {
    const { signKeyPair } = await generateUserKeyPairs();
    const kek = await makeKek("password A");
    const wrongKek = await makeKek("password B");
    const context = { userId: "user-1", type: "signPrivateKey" };

    const locked = await lockPrivateKey(signKeyPair.privateKey, kek, context);
    // Simulates a wrong-password login attempt.
    await expect(
      unlockPrivateKey(locked, wrongKek, context, "Ed25519", ["sign"]),
    ).rejects.toThrow();
  });

  it("fails to unlock tampered ciphertext", async () => {
    const { signKeyPair } = await generateUserKeyPairs();
    const kek = await makeKek();
    const context = { userId: "user-1", type: "signPrivateKey" };

    const locked = await lockPrivateKey(signKeyPair.privateKey, kek, context);
    // Flip one bit in the stored ciphertext, as if an attacker (or a bug on
    // the server) had modified it in the database.
    const tampered = { iv: locked.iv, ct: new Uint8Array(locked.ct) };
    tampered.ct[0] ^= 0xff;

    await expect(
      unlockPrivateKey(tampered, kek, context, "Ed25519", ["sign"]),
    ).rejects.toThrow();
  });

  it("fails to unlock with the wrong userId in the context", async () => {
    const { signKeyPair } = await generateUserKeyPairs();
    const kek = await makeKek();
    const context = { userId: "user-1", type: "signPrivateKey" };

    const locked = await lockPrivateKey(signKeyPair.privateKey, kek, context);
    // Simulates an attacker trying to reattach user-1's locked key to
    // user-2's account — the AAD mismatch must catch this.
    await expect(
      unlockPrivateKey(
        locked,
        kek,
        { userId: "user-2", type: "signPrivateKey" },
        "Ed25519",
        ["sign"],
      ),
    ).rejects.toThrow();
  });

  it("fails to unlock with the wrong type in the context", async () => {
    const { signKeyPair } = await generateUserKeyPairs();
    const kek = await makeKek();
    const context = { userId: "user-1", type: "signPrivateKey" };

    const locked = await lockPrivateKey(signKeyPair.privateKey, kek, context);
    // Simulates trying to unlock a signPrivateKey as if it were an
    // encPrivateKey — a different kind of field-swap attack than user-id.
    await expect(
      unlockPrivateKey(
        locked,
        kek,
        { userId: "user-1", type: "encPrivateKey" },
        "Ed25519",
        ["sign"],
      ),
    ).rejects.toThrow();
  });

  it("uses a unique IV on every lockPrivateKey call", async () => {
    const { signKeyPair } = await generateUserKeyPairs();
    const kek = await makeKek();
    const context = { userId: "user-1", type: "signPrivateKey" };

    // Guards against an IV-reuse regression, which would be catastrophic for
    // AES-GCM under the same kek.
    const a = await lockPrivateKey(signKeyPair.privateKey, kek, context);
    const b = await lockPrivateKey(signKeyPair.privateKey, kek, context);
    expect(a.iv).not.toEqual(b.iv);
  });
});

describe("relockPrivateKey", () => {
  const context = { userId: "user-1", type: "signPrivateKey" };

  async function setup() {
    const { signKeyPair, encKeyPair } = await generateUserKeyPairs();
    const oldKek = await makeKek("old password");
    const newKek = await makeKek("new password");
    const locked = await lockPrivateKey(signKeyPair.privateKey, oldKek, context);
    return { signKeyPair, encKeyPair, oldKek, newKek, locked };
  }

  it("lets the new kek unlock the same Ed25519 key", async () => {
    const { signKeyPair, oldKek, newKek, locked } = await setup();
    const relocked = await relockPrivateKey(locked, oldKek, newKek, context);
    const unlocked = await unlockPrivateKey(relocked, newKek, context, "Ed25519", ["sign"]);
    expect(unlocked.extractable).toBe(false);

    // Verifying with the ORIGINAL public key proves the key pair is unchanged.
    const message = new TextEncoder().encode("message to sign");
    const signature = await crypto.subtle.sign("Ed25519", unlocked, message);
    expect(await crypto.subtle.verify("Ed25519", signKeyPair.publicKey, signature, message)).toBe(
      true,
    );
  });

  it("lets the new kek unlock the same X25519 key", async () => {
    const { encKeyPair, oldKek, newKek } = await setup();
    const encContext = { userId: "user-1", type: "encPrivateKey" };
    const locked = await lockPrivateKey(encKeyPair.privateKey, oldKek, encContext);
    const relocked = await relockPrivateKey(locked, oldKek, newKek, encContext);
    const unlocked = await unlockPrivateKey(relocked, newKek, encContext, "X25519", ["deriveBits"]);

    // Same shared secret as the original key, so wrapped file keys still open.
    const { encKeyPair: peer } = await generateUserKeyPairs();
    const derive = (key: CryptoKey) =>
      crypto.subtle.deriveBits({ name: "X25519", public: peer.publicKey }, key, 256);
    expect(new Uint8Array(await derive(unlocked))).toEqual(
      new Uint8Array(await derive(encKeyPair.privateKey)),
    );
  });

  it("stops the old kek from unlocking the new blob", async () => {
    const { oldKek, newKek, locked } = await setup();
    const relocked = await relockPrivateKey(locked, oldKek, newKek, context);
    await expect(
      unlockPrivateKey(relocked, oldKek, context, "Ed25519", ["sign"]),
    ).rejects.toThrow();
  });

  it("fails with the wrong old kek", async () => {
    const { newKek, locked } = await setup();
    const wrongKek = await makeKek("wrong password");
    await expect(relockPrivateKey(locked, wrongKek, newKek, context)).rejects.toThrow();
  });

  it.each(["ct", "iv"] as const)("fails when the stored %s was tampered with", async (field) => {
    const { oldKek, newKek, locked } = await setup();
    const tampered = { iv: new Uint8Array(locked.iv), ct: new Uint8Array(locked.ct) };
    tampered[field][0] ^= 0x01;
    await expect(relockPrivateKey(tampered, oldKek, newKek, context)).rejects.toThrow();
  });

  it.each([
    ["userId", { userId: "user-2", type: "signPrivateKey" }],
    ["type", { userId: "user-1", type: "encPrivateKey" }],
  ])("fails with the wrong %s in the context", async (_name, wrongContext) => {
    const { oldKek, newKek, locked } = await setup();
    await expect(relockPrivateKey(locked, oldKek, newKek, wrongContext)).rejects.toThrow();
  });

  it("uses a fresh IV every time and leaves its input unchanged", async () => {
    const { oldKek, newKek, locked } = await setup();
    const before = { iv: new Uint8Array(locked.iv), ct: new Uint8Array(locked.ct) };
    const a = await relockPrivateKey(locked, oldKek, newKek, context);
    const b = await relockPrivateKey(locked, oldKek, newKek, context);
    expect(a.iv).not.toEqual(locked.iv);
    expect(a.iv).not.toEqual(b.iv);
    expect(locked).toEqual(before);
    expect(a.ct.length).toBe(locked.ct.length); // the server relies on this
  });
});

describe("assertKeyPairsMatch", () => {
  async function makeKeys() {
    const { encKeyPair, signKeyPair } = await generateUserKeyPairs();
    return {
      encPrivateKey: encKeyPair.privateKey,
      encPublicKey: encKeyPair.publicKey,
      signPrivateKey: signKeyPair.privateKey,
      signPublicKey: signKeyPair.publicKey,
    };
  }

  it("accepts matching key pairs", async () => {
    await expect(assertKeyPairsMatch(await makeKeys())).resolves.toBeUndefined();
  });

  // Simulates a malicious server sending someone else's public key at login.
  it.each(["encPublicKey", "signPublicKey"] as const)("rejects a substituted %s", async (field) => {
    const mine = await makeKeys();
    const other = await makeKeys();
    await expect(assertKeyPairsMatch({ ...mine, [field]: other[field] })).rejects.toThrow(
      "Key pair mismatch",
    );
  });
});
