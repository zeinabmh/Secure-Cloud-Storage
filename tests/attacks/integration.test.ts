import { it, vi, expect } from "vitest";
import { MongoClient } from "mongodb";
import { generateUserKeyPairs, exportPublicKeyRaw } from "@/lib/crypto/asymmetric";
import { clearSession, setSession, getSession } from "@/lib/crypto/keystore";
import { listFiles, upload, openFile, revoke, share } from "@/lib/files/client";
import { decodeB64 } from "@/lib/auth/browserBinary";
import { pinContact } from "@/lib/crypto/contacts";
import { fingerprint } from "@/lib/crypto/fingerprint";
import { unwrapFileKey } from "@/lib/crypto/wrap";

async function account() {
  const {encKeyPair,signKeyPair}=await generateUserKeyPairs();
  const userId=crypto.randomUUID();
  return {userId,email:userId+"@example.invalid",encPublicKey:encKeyPair.publicKey,
    encPrivateKey:encKeyPair.privateKey,signPublicKey:signKeyPair.publicKey,signPrivateKey:signKeyPair.privateKey};
}

// Opt in only. Isolate every collection, including users, behind a random prefix.
it.skipIf(process.env.RUN_FILE_DB!=="1")("publishes, shares, rotates and denies revoked access atomically",async()=>{
  const client=new MongoClient(process.env.MONGODB_URI!);
  const prefix="qa_"+crypto.randomUUID()+"_";
  const db=client.db(undefined,{promoteBuffers:true});
  const names=new Set<string>();
  const collection=(name:string)=>{
    names.add(prefix+name);
    return db.collection(prefix+name);
  };
  const memory=new Map<string,string>();
  vi.stubGlobal("localStorage",{getItem:(k:string)=>memory.get(k)??null,setItem:(k:string,v:string)=>memory.set(k,v)});
  vi.doMock("@/lib/db",()=>({default:Promise.resolve({db:()=>({collection}),withSession:client.withSession.bind(client)})}));
  vi.doMock("@/lib/auth/session",()=>({requireSession:async()=>({userId:getSession().userId})}));
  try {
    const files=await import("@/app/api/files/route");
    const chunks=await import("@/app/api/chunks/route");
    const rotation=await import("@/app/api/revoke/route");
    const handlers:Record<string,(r:Request)=>Promise<Response>>={
      "GET /api/files":files.GET,"POST /api/files":files.POST,"PATCH /api/files":files.PATCH,
      "DELETE /api/chunks":chunks.DELETE,"POST /api/chunks":chunks.POST,"GET /api/chunks":chunks.GET,"POST /api/revoke":rotation.POST,
    };
    vi.stubGlobal("fetch",async(path:string,options:RequestInit)=>{
      const req=new Request("http://localhost"+path,options);
      return handlers[req.method+" "+new URL(req.url).pathname](req);
    });
    const [owner,friend,other]=await Promise.all([account(),account(),account()]);
    for(const person of [owner,friend,other]) {
      await db.collection<{_id:string;email:string;encPublicKey:Buffer;signPublicKey:Buffer}>(prefix+"users").insertOne({
        _id:person.userId,email:person.email,encPublicKey:Buffer.from(await exportPublicKeyRaw(person.encPublicKey)),
        signPublicKey:Buffer.from(await exportPublicKeyRaw(person.signPublicKey))});
      names.add(prefix+"users");
    }
    setSession(owner);
    const text="Private sample".repeat(12);
    await upload(new File([text],"sample.txt"));
    const [original]=await listFiles();
    expect((await openFile(original)).filename).toBe("sample.txt");
    setSession(friend);
    expect(await listFiles()).toHaveLength(0);
    const chunkURL="http://localhost/api/chunks?fileId="+original.fileId+"&version=1&index=0";
    expect((await chunks.GET(new Request(chunkURL))).ok).toBe(false);
    setSession(owner);
    await share(original,friend);
    await share(original,other);
    setSession(friend);
    const pinOwner=async()=>pinContact({userId:owner.userId,email:owner.email,
      fingerprint:await fingerprint(await exportPublicKeyRaw(owner.encPublicKey),await exportPublicKeyRaw(owner.signPublicKey))});
    await pinOwner();
    const [before]=await listFiles();
    expect(await (await openFile(before)).blob.text()).toBe(text);
    setSession(owner);
    const [shared]=await listFiles();
    await expect(revoke({...shared,members:shared.members.filter(m=>m.userId!==other.userId)},friend.userId)).rejects.toThrow();
    expect(await collection("pendingChunks").countDocuments()).toBe(0);
    expect((await listFiles())[0].version).toBe(1);
    await revoke(shared,friend.userId);
    const [after]=await listFiles();
    expect(after.version).toBe(2);
    expect(await collection("chunks").countDocuments({version:1})).toBe(0);
    expect(await (await openFile(after)).blob.text()).toBe(text);
    setSession(friend);
    expect(await listFiles()).toHaveLength(0);
    expect((await chunks.GET(new Request(chunkURL.replace("version=1","version=2")))).ok).toBe(false);
    const grant=before.wrapped;
    await expect(unwrapFileKey({iv:decodeB64(grant.iv),wrappedKey:decodeB64(grant.wrappedKey),ephPub:decodeB64(grant.ephPub)},
      friend.encPrivateKey,friend.encPublicKey,{fileId:before.fileId,version:2,userId:friend.userId})).rejects.toThrow();
    setSession(other);
    await pinOwner();
    expect(await (await openFile((await listFiles())[0])).blob.text()).toBe(text);
  } finally {
    clearSession();
    vi.unstubAllGlobals();
    try {await Promise.all([...names].map(name=>db.collection(name).drop()));}
    finally {await client.close();}
  }
},120000);
