import { describe, expect, it } from "vitest";
import { generateUserKeyPairs } from "../../src/lib/crypto/asymmetric";
import { rewrapForRecipient } from "../../src/lib/crypto/share";
import { unwrapFileKey, wrapFileKey } from "../../src/lib/crypto/wrap";

const file = { fileId: "file-1", version: 1 };

async function makeUser(userId: string) {
  const { encKeyPair } = await generateUserKeyPairs();
  return { userId, encPrivateKey: encKeyPair.privateKey, encPublicKey: encKeyPair.publicKey };
}

// The owner holds a wrapped file key and shares it with the recipient.
async function setup() {
  const [owner, recipient, stranger] = await Promise.all(
    ["owner", "recipient", "stranger"].map(makeUser),
  );
  const fileKey = (await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt",
  ])) as CryptoKey;
  const ownerWrapped = await wrapFileKey(fileKey, owner.encPublicKey, {
    ...file,
    userId: owner.userId,
  });
  const shareContext = { ...file, recipientUserId: recipient.userId };
  const entry = await rewrapForRecipient(
    ownerWrapped,
    owner,
    recipient.encPublicKey,
    shareContext,
  );
  return { owner, recipient, stranger, fileKey, ownerWrapped, shareContext, entry };
}

describe("rewrapForRecipient", () => {
  it("lets the recipient unwrap the same file key", async () => {
    const { recipient, fileKey, entry } = await setup();
    expect(entry.userId).toBe(recipient.userId);

    const unwrapped = await unwrapFileKey(entry, recipient.encPrivateKey, recipient.encPublicKey, {
      ...file,
      userId: entry.userId,
    });
    expect(unwrapped.extractable).toBe(false);

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = new TextEncoder().encode("file contents");
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, fileKey, plaintext);
    const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, unwrapped, ct);
    expect(new Uint8Array(decrypted)).toEqual(plaintext);
  });

  it("can't be unwrapped with anyone else's keys", async () => {
    const { owner, stranger, entry } = await setup();
    for (const other of [owner, stranger]) {
      await expect(
        unwrapFileKey(entry, other.encPrivateKey, other.encPublicKey, {
          ...file,
          userId: entry.userId,
        }),
      ).rejects.toThrow();
    }
  });

  it.each([
    ["fileId", { fileId: "file-2" }],
    ["version", { version: 2 }],
    ["userId", { userId: "stranger" }],
  ])("can't be unwrapped with a changed %s", async (_name, change) => {
    const { recipient, entry } = await setup();
    await expect(
      unwrapFileKey(entry, recipient.encPrivateKey, recipient.encPublicKey, {
        ...file,
        userId: entry.userId,
        ...change,
      }),
    ).rejects.toThrow();
  });

  it("fails when the sharer doesn't hold the file key", async () => {
    const { recipient, stranger, ownerWrapped, shareContext } = await setup();
    await expect(
      rewrapForRecipient(ownerWrapped, stranger, recipient.encPublicKey, shareContext),
    ).rejects.toThrow();
  });

  it("fails when the file context doesn't match the sharer's own entry", async () => {
    const { owner, recipient, ownerWrapped, shareContext } = await setup();
    await expect(
      rewrapForRecipient(ownerWrapped, owner, recipient.encPublicKey, {
        ...shareContext,
        version: 2,
      }),
    ).rejects.toThrow();
  });
});
