import { encodeB64 as encode } from "@/lib/auth/browserBinary";
import { getSession } from "@/lib/crypto/keystore";
import { exportPublicKeyRaw } from "@/lib/crypto/asymmetric";
import { wrapFileKey } from "@/lib/crypto/wrap";
import { type AccessEntry } from "@/lib/crypto/share";
import { buildSignedData, signFile } from "@/lib/crypto/signature";
import { encryptFile, encryptName, generateFileKey, type Encrypted } from "@/lib/crypto/symmetric";

export type Recipient={userId:string;encPublicKey:CryptoKey};
const pack=(p:Encrypted)=>({iv:encode(p.iv),ct:encode(p.ct)});
function approval(fileId:string,version:number,userId:string,publicKey:string) {
  return new TextEncoder().encode(JSON.stringify(["grant-v1",fileId,version,userId,publicKey]));
}
async function encodeGrant(g:AccessEntry, publicKey:CryptoKey,fileId:string,version:number) {
  const raw=encode(await exportPublicKeyRaw(publicKey));
  const proof=encode(await signFile(getSession().signPrivateKey,approval(fileId,version,g.userId,raw)));
  return {userId:g.userId,proof,encPublicKey:raw,
    wrappedKey:encode(g.wrappedKey),iv:encode(g.iv),ephPub:encode(g.ephPub)};
}
async function request<T>(path:string, body?:unknown, method=body?"POST":"GET"):Promise<T> {
  const res=await fetch("/api/"+path,{method,cache:"no-store",...(body?{
    headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}:{})});
  if(!res.ok) throw new Error("Blocked");
  return res.json();
}
function check(ok:unknown):asserts ok {
  if(!ok) throw new Error("Blocked");
}

export async function prepareVersion(blob:Blob, filename:string, fileId:string, version:number, recipients:Recipient[]) {
  const me=getSession();
  const key=await generateFileKey();
  const chunks=await encryptFile(key,blob,fileId,version);
  const name=await encryptName(key,filename,fileId,version);
  const data=await buildSignedData(chunks,fileId,version,me.userId,name);
  const signature=encode(await signFile(me.signPrivateKey,data));
  const access=await Promise.all(recipients.map(async ({userId,encPublicKey})=>{
    const grant=await wrapFileKey(key,encPublicKey,{fileId,version,userId});
    return encodeGrant({userId,...grant},encPublicKey,fileId,version);
  }));
  const uploadId=crypto.randomUUID();
  for (const [index,chunk] of chunks.entries()) {
    check(getSession()===me);
    await request("chunks",{fileId,version,uploadId,index,...pack(chunk)});
  }
  return {fileId,version,uploadId,size:blob.size,access,encName:pack(name),signature};
}

export async function upload(file:File) {
  const me=getSession();
  const doc=await prepareVersion(file,file.name,crypto.randomUUID(),1,[me]);
  await request("files",doc);
}

