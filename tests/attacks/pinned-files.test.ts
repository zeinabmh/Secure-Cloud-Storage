import { it, vi, expect, afterEach } from "vitest";
import { generateUserKeyPairs, exportPublicKeyRaw } from "@/lib/crypto/asymmetric";
import { getSession, setSession, clearSession } from "@/lib/crypto/keystore";
import { contactStatus, pinContact } from "@/lib/crypto/contacts";
import { fingerprint } from "@/lib/crypto/fingerprint";
import { encodeB64,decodeB64 } from "@/lib/auth/browserBinary";
import { prepareVersion,openFile,listName,revoke,revokeLabels,signerStatus, type Item } from "@/lib/files/client";
import { unwrapFileKey } from "@/lib/crypto/wrap";
import { decryptFile } from "@/lib/crypto/symmetric";

afterEach(()=>{clearSession();vi.unstubAllGlobals();});

async function user() {
  const {encKeyPair:e,signKeyPair:s}=await generateUserKeyPairs();
  return {userId:crypto.randomUUID(),encPublicKey:e.publicKey,encPrivateKey:e.privateKey,
    signPublicKey:s.publicKey,signPrivateKey:s.privateKey};
}
async function setup() {
  const [owner,reader]=await Promise.all([user(),user()]);
  const memory=new Map<string,string>();
  vi.stubGlobal("localStorage",{getItem:(k:string)=>memory.get(k)??null,setItem:(k:string,v:string)=>memory.set(k,v)});
  const chunks:{ct:string;iv:string}[]=[];
  const fetcher=vi.fn(async(_:string,options:RequestInit)=>{
    if(options.method==="POST") {
      chunks.push(JSON.parse(String(options.body)));
      return Response.json({});
    }
    return Response.json(chunks[0]);
  });
  vi.stubGlobal("fetch",fetcher);
  setSession(owner);
  const doc=await prepareVersion(new Blob(["sample"]),"file.txt","test",1,[owner,reader]);
  const encPublicKey=await exportPublicKeyRaw(owner.encPublicKey);
  const signPublicKey=await exportPublicKeyRaw(owner.signPublicKey);
  const part=chunks[0];
  const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",
    new Uint8Array([...decodeB64(part.iv),...decodeB64(part.ct)])));
  const item:Item={...doc,hashes:[encodeB64(digest)],ownerId:owner.userId,ownerEmail:"wrong@example.invalid",
    encPublicKey:encodeB64(encPublicKey),signPublicKey:encodeB64(signPublicKey),totalChunks:1,
    changedAt:"",members:[],wrapped:doc.access[1]};
  setSession(reader);
  async function trust() {
    pinContact({userId:owner.userId,email:"owner@example.invalid",fingerprint:await fingerprint(encPublicKey,signPublicKey)});
    expect(await contactStatus({userId:owner.userId,encPublicKey,signPublicKey})).toBe("trusted");
  }
  fetcher.mockClear();
  return {item,trust,owner,reader,fetcher,chunks,doc};
}
it("refuses unknown and substituted signer keys before downloading or revealing a name",async()=>{
  const {item,trust,fetcher,reader}=await setup();
  expect(await signerStatus(item)).toBe("unverified");
  await expect(openFile(item)).rejects.toThrow();
  await expect(listName(item)).rejects.toThrow();
  await trust();
  const changed={...item,signPublicKey:encodeB64(await exportPublicKeyRaw(reader.signPublicKey))};
  expect(await signerStatus(changed)).toBe("changed");
  await expect(openFile(changed)).rejects.toThrow();
  await expect(listName(changed)).rejects.toThrow();
  expect(fetcher).not.toHaveBeenCalled();
});
it("checks signed names locally and retrieves contents only on demand",async()=>{
  const {item,trust,fetcher}=await setup();
  await trust();
  expect(await listName(item)).toBe("file.txt");
  await expect(listName({...item,hashes:["bad"]})).rejects.toThrow();
  expect(fetcher).not.toHaveBeenCalled();
  expect(await (await openFile(item)).blob.text()).toBe("sample");
  expect(fetcher).toHaveBeenCalledTimes(1);
  await expect(openFile({...item,version:2})).rejects.toThrow();
});
it("checks even the removed grant and shows the pinned recipient",async()=>{
  const {item,owner,reader,doc,fetcher}=await setup();
  setSession(owner);
  const m=doc.access[1];
  const owned={...item,wrapped:doc.access[0],members:doc.access};
  pinContact({userId:reader.userId,email:"reader@example.invalid",
    fingerprint:await fingerprint(await exportPublicKeyRaw(reader.encPublicKey),await exportPublicKeyRaw(reader.signPublicKey))});
  expect((await revokeLabels(owned)).get(reader.userId)).toBe("reader@example.invalid");
  const forged={...owned,members:[{...m,proof:doc.access[0].proof}]};
  await expect(revoke(forged,reader.userId)).rejects.toThrow();
  expect(fetcher).not.toHaveBeenCalled();
});
it("old recipient key cannot decrypt the replacement version",async()=>{
  const {item,doc,owner,reader,chunks}=await setup();
  const grant=doc.access[1];
  const key=await unwrapFileKey({iv:decodeB64(grant.iv),wrappedKey:decodeB64(grant.wrappedKey),ephPub:decodeB64(grant.ephPub)},
    reader.encPrivateKey,reader.encPublicKey,{fileId:item.fileId,version:1,userId:getSession().userId});
  setSession(owner);
  await revoke({...item,wrapped:doc.access[0],members:doc.access},reader.userId);
  const next=chunks[1];
  await expect(decryptFile(key,[{ct:decodeB64(next.ct),iv:decodeB64(next.iv)}],item.fileId,2)).rejects.toThrow();
});
