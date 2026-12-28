import { it, expect } from "vitest";
import { buildSignedData, signFile, verifyFile } from "@/lib/crypto/signature";
import { generateFileKey, encryptFile, encryptName } from "@/lib/crypto/symmetric";

it("binds identity, version, encrypted filename and ordered contents to the signer", async () => {
  const pair = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
  const key = await generateFileKey();
  const chunks = await encryptFile(key, new Blob(["hello"]), "a", 1);
  const name = await encryptName(key, "hello", "a", 1);
  const data = await buildSignedData(chunks, "a", 1, "owner", name);
  const sig = await signFile(pair.privateKey, data);
  expect(await verifyFile(pair.publicKey, sig, data)).toBe(true);
  for (const [id, v, owner] of [["b",1,"owner"],["a",2,"owner"],["a",1,"other"]] as const) {
    expect(await verifyFile(pair.publicKey, sig, await buildSignedData(chunks,id,v,owner,name))).toBe(false);
  }
  sig[0] ^= 1;
  expect(await verifyFile(pair.publicKey, sig, data)).toBe(false);
});
