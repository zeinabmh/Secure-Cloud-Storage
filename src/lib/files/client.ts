import { decodeB64 as decode, encodeB64 as encode } from "@/lib/auth/browserBinary";
import { contactStatus, NOT_CERTIFIED, pinnedEmail } from "@/lib/crypto/contacts";
import type { Certificate } from "@/lib/crypto/certificate";
import { getSession, isSafeMode } from "@/lib/crypto/keystore";
import { importPublicKeyRaw, exportPublicKeyRaw } from "@/lib/crypto/asymmetric";
import { unwrapFileKey, wrapFileKey } from "@/lib/crypto/wrap";
import { rewrapForRecipient, type AccessEntry } from "@/lib/crypto/share";
import { signedManifest, buildSignedData, signFile, verifyFile } from "@/lib/crypto/signature";
import { encryptFile, encryptName, decryptFile, decryptName, generateFileKey, type Encrypted } from "@/lib/crypto/symmetric";
import type { ShareRecipient } from "@/components/ShareDialog";

type Packed={iv:string;ct:string};
export type Item={
  fileId:string; version:number; ownerId:string; ownerEmail:string; encPublicKey:string; signPublicKey:string;
  ownerCertificate?:Certificate|null;
  hashes?:string[]; size:number; totalChunks:number; changedAt:string; signature:string; encName:Packed;
  members:{userId:string;proof:string;encPublicKey:string;
    account?:{email:string;encPublicKey:string;signPublicKey:string;certificate?:Certificate|null}}[];
  wrapped:{iv:string;wrappedKey:string;ephPub:string};
};
export type Recipient={userId:string;encPublicKey:CryptoKey};
const pack=(p:Encrypted)=>({iv:encode(p.iv),ct:encode(p.ct)});
const unpack=(p:Packed)=>({iv:decode(p.iv),ct:decode(p.ct)});
function wrapped(item:Item) {
  const w=item.wrapped;
  return {iv:decode(w.iv),wrappedKey:decode(w.wrappedKey),ephPub:decode(w.ephPub)};
}
function approval(fileId:string,version:number,userId:string,publicKey:string) {
  return new TextEncoder().encode(JSON.stringify(["grant-v1",fileId,version,userId,publicKey]));
}
async function encodeGrant(g:AccessEntry, publicKey:CryptoKey,fileId:string,version:number) {
  const raw=encode(await exportPublicKeyRaw(publicKey));
  const proof=encode(await signFile(getSession().signPrivateKey,approval(fileId,version,g.userId,raw)));
  return {userId:g.userId,proof,encPublicKey:raw,
    wrappedKey:encode(g.wrappedKey),iv:encode(g.iv),ephPub:encode(g.ephPub)};
}
export class IntegrityError extends Error {}
class ServiceError extends Error {}
export function errorText(error:unknown) {
  if(error instanceof IntegrityError) return "Blocked. File verification failed.";
  if(error instanceof ServiceError) return error.message;
  return "Unable to complete this operation. Refresh and try again.";
}
async function request<T>(path:string, body?:unknown, method=body?"POST":"GET"):Promise<T> {
  let res:Response;
  try { res=await fetch("/api/"+path,{method,cache:"no-store",...(body?{
    headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}:{})});
  } catch { throw new ServiceError("Connection lost. Check your network and retry."); }
  if(res.status===422) throw new IntegrityError();
  if(!res.ok) {
    const messages:Record<number,string>={
      401:"Session expired. Sign in again.",403:"Access is no longer available. Refresh your files.",
      409:method==="PATCH"?"Already shared or file changed. Refresh your files.":"Upload conflict. Refresh and retry.",
      413:"Storage limit exceeded.",429:"Upload rate limit reached. Try again later."
    };
    throw new ServiceError(messages[res.status] ?? (res.status>=500?"Service unavailable. Try again later.":"Request failed. Refresh and retry."));
  }
  try {return await res.json();} catch {throw new ServiceError("Incomplete response. Please retry.");}
}
export const listFiles=()=>request<Item[]>("files");

function check(ok:unknown):asserts ok {
  if(!ok) throw new IntegrityError();
}

// Safe mode is read-only. The page disables these actions too, but this is the real check.
function refuseInSafeMode(message:string) {
  if(isSafeMode()) throw new ServiceError(message);
}

// Store a high-water mark and a digest only. Never persist keys or filenames.
export function remember(storage:Storage, user:string, fileId:string, version:number, signer:string) {
  const slot="verified-v1:"+user+":"+fileId;
  const old=storage.getItem(slot);
  if(old) {
    const previous=JSON.parse(old);
    check(previous.version<=version && previous.signer===signer);
  }
  storage.setItem(slot,JSON.stringify({version,signer}));
}

export async function signerStatus(item:Item) {
  if(item.ownerId===getSession().userId) return "trusted";
  // Before contactStatus, which could pin a key from a server we no longer trust.
  refuseInSafeMode("Files from other people can't be opened in safe mode.");
  return contactStatus({userId:item.ownerId,encPublicKey:decode(item.encPublicKey),
    signPublicKey:decode(item.signPublicKey),email:item.ownerEmail,
    certificate:item.ownerCertificate});
}

async function readFile(item:Item, preview:boolean) {
  try { return await authenticate(item,preview); }
  catch(error) {
    if(error instanceof ServiceError || error instanceof IntegrityError) throw error;
    if(error instanceof DOMException && ["OperationError","DataError","InvalidCharacterError"].includes(error.name))
      throw new IntegrityError();
    throw error;
  }
}
async function authenticate(item:Item, preview:boolean) {
  const trust=await signerStatus(item);
  // Not an integrity failure, so it must not mark the file as Blocked for good.
  if(trust==="uncertified") throw new ServiceError(NOT_CERTIFIED+".");
  check(trust==="trusted");
  const me=getSession();
  const {fileId,version,ownerId,totalChunks}=item;
  check(Number.isSafeInteger(version) && version>0 && Number.isSafeInteger(item.size) && item.size>=0);
  check(totalChunks===Math.max(1,Math.ceil(item.size/1048576)));
  const key=await unwrapFileKey(wrapped(item),me.encPrivateKey,me.encPublicKey,{fileId,version,userId:me.userId});
  const chunks:Encrypted[]=[];
  const hashes=preview ? item.hashes : undefined;
  if(preview) check(hashes && hashes.length===totalChunks);
  for(let index=0;!preview && index<totalChunks;index++) {
    const query=new URLSearchParams({fileId,version:String(version),index:String(index)});
    chunks.push(unpack(await request<Packed>("chunks?"+query)));
  }
  const name=unpack(item.encName);
  const data=await (hashes ? signedManifest(hashes,fileId,version,ownerId,name) : buildSignedData(chunks,fileId,version,ownerId,name));
  const signer=ownerId===me.userId ? me.signPublicKey : await importPublicKeyRaw(decode(item.signPublicKey),"Ed25519");
  check(await verifyFile(signer,decode(item.signature),data));
  const digest=encode(new Uint8Array(await crypto.subtle.digest("SHA-256",await exportPublicKeyRaw(signer))));
  remember(localStorage,me.userId,fileId,version,digest);
  const blob=preview ? null : await decryptFile(key,chunks,fileId,version);
  if(blob) check(blob.size===item.size);
  const filename=await decryptName(key,name,fileId,version);
  if(getSession()!==me) throw new ServiceError("Session changed. Sign in again.");
  return {blob,filename};
}

export async function listName(item:Item) {
  return (await readFile(item,true)).filename;
}

// Record only a failed check, never a permanent claim that content is valid.
const failedChecks = new Set<string>();
function failureSlot(userId:string,item:Item) {
  return "blocked-v1:"+JSON.stringify([userId,item.fileId,item.version]);
}

export function downloadBlocked(userId:string,item:Item) {
  const slot=failureSlot(userId,item);
  try { return failedChecks.has(slot) || localStorage.getItem(slot)==="1"; }
  catch { return failedChecks.has(slot); }
}

export async function openFile(item:Item) {
  const slot=failureSlot(getSession().userId,item);
  try {
    const {blob,filename}=await readFile(item,false);
    check(blob);
    failedChecks.delete(slot);
    try { localStorage.removeItem(slot); } catch { /* Storage may be disabled. */ }
    return {blob,filename};
  } catch(error) {
    if(error instanceof IntegrityError) {
      failedChecks.add(slot);
      try { localStorage.setItem(slot,"1"); } catch { /* Keep the in-memory warning. */ }
    }
    throw error;
  }
}

export type Progress={step:"upload"|"sign"|"done";done:number;total:number};
type OnProgress=(progress:Progress)=>void;

export async function prepareVersion(blob:Blob, filename:string, fileId:string, version:number, recipients:Recipient[],
  onProgress?:OnProgress, signal?:AbortSignal) {
  refuseInSafeMode("Uploading is disabled in safe mode.");
  const me=getSession();
  const key=await generateFileKey();
  const chunks=await encryptFile(key,blob,fileId,version);
  const name=await encryptName(key,filename,fileId,version);
  const uploadId=crypto.randomUUID();
  const total=chunks.length;
  const checkActive=()=>{
    if(signal?.aborted) throw new ServiceError("Upload cancelled.");
    if(getSession()!==me) throw new ServiceError("Session changed. Sign in again.");
  };
  try {
  onProgress?.({step:"upload",done:0,total});
  for (const [index,chunk] of chunks.entries()) {
    checkActive();
    await request("chunks",{fileId,version,uploadId,index,...pack(chunk)});
    onProgress?.({step:"upload",done:index+1,total});
  }
  checkActive();
  onProgress?.({step:"sign",done:total,total});
  const data=await buildSignedData(chunks,fileId,version,me.userId,name);
  const signature=encode(await signFile(me.signPrivateKey,data));
  const access=await Promise.all(recipients.map(async ({userId,encPublicKey})=>{
    const grant=await wrapFileKey(key,encPublicKey,{fileId,version,userId});
    return encodeGrant({userId,...grant},encPublicKey,fileId,version);
  }));
  return {fileId,version,uploadId,size:blob.size,access,encName:pack(name),signature};
  } catch(error) {
    await discard(uploadId);
    throw error;
  }
}

async function discard(uploadId:string) {
  // The TTL index handles offline browsers and interrupted cleanup.
  await request("chunks",{uploadId},"DELETE").catch(()=>undefined);
}

async function commitUpload(path:string,doc:{uploadId:string}) {
  try {await request(path,doc);}
  catch(error) {await discard(doc.uploadId);throw error;}
}

export async function upload(file:File, onProgress?:OnProgress, signal?:AbortSignal) {
  const me=getSession();
  let total=1;
  const doc=await prepareVersion(file,file.name,crypto.randomUUID(),1,[me],p=>{total=p.total;onProgress?.(p);},signal);
  await commitUpload("files",doc);
  onProgress?.({step:"done",done:total,total});
}

export async function revokeLabels(item:Item) {
  const me=getSession();
  check(me.userId===item.ownerId);
  const labels=new Map<string,string>();
  for(const member of item.members) {
    if(member.userId===me.userId) continue;
    const {userId,encPublicKey,proof}=member;
    check(!labels.has(userId));
    check(await verifyFile(me.signPublicKey,decode(proof),approval(item.fileId,item.version,userId,encPublicKey)));
    const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",decode(encPublicKey)));
    const hex=Array.from(digest,b=>b.toString(16).padStart(2,"0")).join("");
    labels.set(userId,pinnedEmail(userId) ?? "Encryption key SHA-256 "+hex);
  }
  return labels;
}

// Everyone who would keep access, but whose key we can't trust with a new file
// key: re-wrapping it for them would be sharing with them again.
async function untrustedMembers(item:Item,removed:string) {
  const me=getSession();
  const ids:string[]=[];
  for(const {userId,encPublicKey,account} of item.members) {
    if(userId===me.userId || userId===removed) continue;
    const status=account && account.encPublicKey===encPublicKey ? await contactStatus({userId,email:account.email,
      encPublicKey:decode(account.encPublicKey),signPublicKey:decode(account.signPublicKey),certificate:account.certificate}) : "changed";
    if(status!=="trusted") ids.push(userId);
  }
  return ids;
}

/**
 * Re-encrypts the file with a new key for everyone except `removed` and members
 * whose key isn't trusted. `confirm` gets the labels of those members before
 * anything is sent. Without it, the revoke stops if there are any.
 * Returns the IDs of everyone who lost access.
 */
export async function revoke(item:Item,removed:string,confirm:(alsoRemoved:string[])=>boolean|Promise<boolean>=alsoRemoved=>!alsoRemoved.length) {
  refuseInSafeMode("Removing access is disabled in safe mode.");
  const labels=await revokeLabels(item);
  const me=getSession();
  check(me.userId===item.ownerId && removed!==me.userId && item.members.some(m=>m.userId===removed));
  const untrusted=await untrustedMembers(item,removed);
  if(!await confirm(untrusted.map(userId=>labels.get(userId) ?? userId)))
    throw new ServiceError("Nothing was changed and no access was removed.");
  const gone=[removed,...untrusted];
  const {blob,filename}=await openFile(item);
  const recipients:Recipient[]=[me];
  for(const m of item.members) {
    if(m.userId===me.userId || gone.includes(m.userId)) continue;
    // Only re-wrap for public keys previously approved by the owner.
    check(await verifyFile(me.signPublicKey,decode(m.proof),
      approval(item.fileId,item.version,m.userId,m.encPublicKey)));
    recipients.push({userId:m.userId,encPublicKey:await importPublicKeyRaw(decode(m.encPublicKey),"X25519")});
  }
  const doc=await prepareVersion(blob,filename,item.fileId,item.version+1,recipients);
  const replacement={...doc,removed:gone};
  await commitUpload("revoke",replacement);
  const digest=encode(new Uint8Array(await crypto.subtle.digest("SHA-256",await exportPublicKeyRaw(me.signPublicKey))));
  remember(localStorage,me.userId,item.fileId,doc.version,digest);
  return gone;
}

export async function share(item:Item,recipient:ShareRecipient) {
  refuseInSafeMode("Sharing is disabled in safe mode.");
  const {fileId,version}=item;
  const entry=await rewrapForRecipient(wrapped(item),getSession(),recipient.encPublicKey,
    {fileId,version,recipientUserId:recipient.userId});
  await request("files",{fileId,version,entry:await encodeGrant(entry,recipient.encPublicKey,fileId,version)},"PATCH");
}

// Needs no signature check, so the owner can also remove a Blocked file.
export async function deleteFile(item:Item) {
  refuseInSafeMode("Deleting is disabled in safe mode.");
  await request("files",{fileId:item.fileId},"DELETE");
}
