import { describe, expect, it } from "vitest";
import { generateUserKeyPairs } from "../../src/lib/crypto/asymmetric";
import { deriveKeys, generateSalt } from "../../src/lib/crypto/kdf";
import { lockPrivateKey, unlockPrivateKey } from "../../src/lib/crypto/keystore";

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
