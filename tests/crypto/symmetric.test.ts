import { expect, it } from "vitest";
import { decryptFile, decryptName, encryptFile, encryptName, generateFileKey } from "../../src/lib/crypto/symmetric";

it.each([0, 1, 1048576, 1048577])("round trips %i bytes", async size => {
  const key = await generateFileKey();
  const file = new Blob(["A".repeat(size)]);
  const chunks = await encryptFile(key, file, "a", 1);
  expect(chunks).toHaveLength(size > 1048576 ? 2 : 1);
  expect(chunks[0].ct.length).toBe(Math.min(size, 1048576) + 16);
  const restored = await decryptFile(key, chunks, "a", 1);
  expect(await restored.text()).toBe(await file.text());
});

it("authenticates the filename separately from file contents", async () => {
  const key = await generateFileKey();
  const name = "علامات.pdf";
  const part = await encryptName(key, name, "a", 1);
  expect(await decryptName(key, part, "a", 1)).toBe(name);
  await expect(decryptName(key, part, "b", 1)).rejects.toThrow();
  await expect(decryptFile(key, [part], "a", 1)).rejects.toThrow();
});

it("uses fresh IVs and requires the original key, order, version and complete file", async () => {
  const key = await generateFileKey();
  const chunks = await encryptFile(key, new Blob([new Uint8Array(1048577)]), "a", 1);
  const [a, b] = chunks;
  expect(a.iv).toHaveLength(12);
  expect(a.iv).not.toEqual(b.iv);
  await expect(decryptFile(await generateFileKey(), chunks, "a", 1)).rejects.toThrow();
  await expect(decryptFile(key, chunks, "a", 2)).rejects.toThrow();
  for (const invalid of [[], [b, a], [a], [b]]) {
    await expect(decryptFile(key, invalid, "a", 1)).rejects.toThrow();
  }
});

it.each(["iv", "ciphertext", "tag"])("rejects a changed %s", async field => {
  const key = await generateFileKey();
  const [part] = await encryptFile(key, new Blob(["hello"]), "a", 1);
  const bytes = field === "iv" ? part.iv : part.ct;
  bytes[field === "tag" ? bytes.length - 1 : 0] ^= 1;
  await expect(decryptFile(key, [part], "a", 1)).rejects.toThrow();
});
