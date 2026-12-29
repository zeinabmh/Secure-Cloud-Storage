import { it, vi, expect, afterEach } from "vitest";
import { generateUserKeyPairs, exportPublicKeyRaw } from "@/lib/crypto/asymmetric";
import { getSession, setSession, clearSession } from "@/lib/crypto/keystore";
import { contactStatus, pinContact, pinKind } from "@/lib/crypto/contacts";
import { fingerprint } from "@/lib/crypto/fingerprint";
import { encodeB64,decodeB64 } from "@/lib/auth/browserBinary";
import { errorText,prepareVersion,downloadBlocked,openFile,listName,revoke,revokeLabels,signerStatus, type Item } from "@/lib/files/client";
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
it("pins an unknown signer on first use and opens the file",async()=>{
  const {item,owner}=await setup();
  expect(await signerStatus(item)).toBe("trusted");
  expect(pinKind(owner.userId)).toBe("first-use");
  expect(await listName(item)).toBe("file.txt");
  expect(await (await openFile(item)).blob.text()).toBe("sample");
});
it.each(["first-use","verified"])("refuses substituted signer keys of a %s contact before downloading or revealing a name",async kind=>{
  const {item,trust,fetcher,reader,owner}=await setup();
  if(kind==="verified") await trust();
  else await signerStatus(item);
  expect(pinKind(owner.userId)).toBe(kind);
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
it("retains an integrity failure across metadata refresh for only this reader and version",async()=>{
  const {item,trust,reader,owner,chunks}=await setup();
  await trust();
  const bytes=decodeB64(chunks[0].ct);
  bytes[0]^=1;
  chunks[0].ct=encodeB64(bytes);
  await expect(openFile(item)).rejects.toThrow();
  expect(await listName(item)).toBe("file.txt");
  expect(downloadBlocked(reader.userId,structuredClone(item))).toBe(true);
  expect(downloadBlocked(owner.userId,item)).toBe(false);
  expect(downloadBlocked(reader.userId,{...item,version:2})).toBe(false);
  expect(localStorage.getItem("blocked-v1:"+JSON.stringify([reader.userId,item.fileId,1]))).toBe("1");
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

async function rotation(change:(account:{email:string;encPublicKey:string;signPublicKey:string},fake:string)=>void) {
  const {owner,reader,fetcher,chunks}=await setup();
  const remaining=await user();
  setSession(owner);
  chunks.length=0;
  const doc=await prepareVersion(new Blob(["sample"]),"file.txt","shared",1,[owner,reader,remaining]);
  const keys=async(u:typeof remaining)=>({encPublicKey:encodeB64(await exportPublicKeyRaw(u.encPublicKey)),
    signPublicKey:encodeB64(await exportPublicKeyRaw(u.signPublicKey))});
  const mine=await keys(owner);
  const account={email:"remaining@example.invalid",...await keys(remaining)};
  // The owner already knows this person from sharing with them.
  await contactStatus({userId:remaining.userId,email:account.email,
    encPublicKey:decodeB64(account.encPublicKey),signPublicKey:decodeB64(account.signPublicKey)});
  change(account,(await keys(await user())).encPublicKey);
  const item:Item={...doc,ownerId:owner.userId,ownerEmail:"",...mine,totalChunks:1,changedAt:"",wrapped:doc.access[0],
    members:doc.access.map(g=>g.userId===remaining.userId?{...g,account}:g)};
  fetcher.mockClear();
  return {item,reader,remaining,fetcher};
}
it("rotates when the remaining reader's keys match their pin",async()=>{
  const {item,reader,remaining,fetcher}=await rotation(()=>{});
  await revoke(item,reader.userId);
  const sent=fetcher.mock.calls.filter(([path])=>path==="/api/revoke");
  expect(sent).toHaveLength(1);
  const access:{userId:string}[]=JSON.parse(String(sent[0][1].body)).access;
  expect(access.map(g=>g.userId)).toEqual([item.ownerId,remaining.userId]);
});
it.each(["encPublicKey","signPublicKey"] as const)("stops a rotation before any request when a remaining reader's %s changed",async field=>{
  const {item,reader,remaining,fetcher}=await rotation((account,fake)=>{account[field]=fake;});
  const error=await revoke(item,reader.userId).catch(e=>e);
  expect(errorText(error)).toBe("The key of remaining@example.invalid has changed. "+
    "Nothing was changed and no access was removed. Remove that person first.");
  expect(fetcher).not.toHaveBeenCalled();
  // The person with the changed key can still be removed.
  item.members=item.members.filter(m=>m.userId!==reader.userId);
  await revoke(item,remaining.userId);
  expect(fetcher.mock.calls.some(([path])=>path==="/api/revoke")).toBe(true);
});
