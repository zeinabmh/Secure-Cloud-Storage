import { afterEach, expect, it, vi } from "vitest";
import { generateUserKeyPairs } from "@/lib/crypto/asymmetric";
import { clearSession, setSession } from "@/lib/crypto/keystore";
import { openFile, prepareVersion, type Item } from "@/lib/files/client";

afterEach(()=>{clearSession();vi.unstubAllGlobals();});

async function setup() {
  const keys=await generateUserKeyPairs();
  const me={userId:crypto.randomUUID(),encPrivateKey:keys.encKeyPair.privateKey,
    encPublicKey:keys.encKeyPair.publicKey,signPrivateKey:keys.signKeyPair.privateKey,
    signPublicKey:keys.signKeyPair.publicKey};
  setSession(me);
  const memory=new Map<string,string>();
  vi.stubGlobal("localStorage",{getItem:(k:string)=>memory.get(k)??null,setItem:(k:string,v:string)=>memory.set(k,v)});
  const uploaded:{iv:string;ct:string}[]=[];
  vi.stubGlobal("fetch",async (_:string, options:RequestInit)=>{
    const {iv,ct}=JSON.parse(String(options.body));
    uploaded.push({iv,ct});
    return Response.json({});
  });
  async function fixture(fileId:string,version:number,size=15) {
    const start=uploaded.length;
    const doc=await prepareVersion(new Blob([new Uint8Array(size)]),"notes.txt",fileId,version,[me]);
    const chunks=uploaded.slice(start);
    const item:Item={...doc,wrapped:doc.access[0],ownerId:me.userId,ownerEmail:"",encPublicKey:"",signPublicKey:"",
      members:[],changedAt:"",totalChunks:chunks.length};
    return {item,chunks};
  }
  return fixture;
}
type Sample=Awaited<ReturnType<Awaited<ReturnType<typeof setup>>>>;
function read({item,chunks}:Sample) {
  vi.stubGlobal("fetch",async(url:string)=>{
    const i=Number(new URL(url,"https://example.invalid").searchParams.get("index"));
    return chunks[i]?Response.json(chunks[i]):new Response(null,{status:404});
  });
  return openFile(item);
}
function changed(value:string,offset=0) {
  const bytes=Buffer.from(value,"base64");
  bytes[offset<0?bytes.length-1:offset]^=1;
  return bytes.toString("base64");
}
it("rejects a complete older signed snapshot after seeing version two",async()=>{
  const fixture=await setup();
  const v1=await fixture("a",1),v2=await fixture("a",2);
  expect((await read(v1)).filename).toBe("notes.txt");
  expect((await read(v2)).filename).toBe("notes.txt");
  await expect(read(v1)).rejects.toThrow();
});
it("rejects exchanged file contents and changed signed fields",async()=>{
  const fixture=await setup();
  const a=await fixture("a",1),b=await fixture("b",1);
  await expect(read({...a,chunks:b.chunks})).rejects.toThrow();
  await expect(read({...b,chunks:a.chunks})).rejects.toThrow();
  for(const field of ["iv","ct"] as const) {
    const copy=structuredClone(a);
    copy.item.encName[field]=changed(copy.item.encName[field]);
    await expect(read(copy)).rejects.toThrow();
  }
  for(const field of ["iv","ct","tag","signature"] as const) {
    const {item,chunks}=structuredClone(a);
    if(field==="signature") item.signature=changed(item.signature);
    else if(field==="iv") chunks[0].iv=changed(chunks[0].iv);
    else chunks[0].ct=changed(chunks[0].ct,field==="tag"?-1:0);
    await expect(read({item,chunks})).rejects.toThrow();
  }
});
it("requires every chunk in signed order",async()=>{
  const sample=await (await setup())("a",1,1048577);
  expect((await read(sample)).blob.size).toBe(1048577);
  await expect(read({...sample,chunks:[...sample.chunks].reverse()})).rejects.toThrow();
  await expect(read({...sample,chunks:sample.chunks.slice(0,1)})).rejects.toThrow();
});
