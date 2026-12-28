import { createHash } from "node:crypto";
import { type ClientSession } from "mongodb";
import clientPromise from "@/lib/db";
import { requireSession } from "@/lib/auth/session";
import type { UserDoc } from "@/lib/auth/db";

export type Part = { iv: Buffer; ct: Buffer };
export type Grant = { userId: string; iv: Buffer; wrappedKey: Buffer; ephPub: Buffer; proof: Buffer; encPublicKey: Buffer };
export type RecordDoc = {
  _id: string; version: number; ownerId: string; encName: Part; size: number;
  hashes?: Buffer[]; totalChunks: number; createdAt: Date; changedAt: Date; signature: Buffer; access: Grant[];
};
type Chunk = Part & {fileId: string; version: number; index: number; uploadId?: string; ownerId?: string; expiresAt?: Date};
export const MB = 1048576;
export const QUOTA = 128 * MB;
export class StorageLimit extends Error {}
export function enforceQuota(used:number, additional:number) {
  if(used + Math.max(4096, additional)>QUOTA) throw new StorageLimit();
}
export class InvalidRequest extends Error {}
export function check(ok: unknown): asserts ok {
  if (!ok) throw new InvalidRequest();
}
export function id(value: unknown) {
  check(typeof value === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value));
  return value;
}
export function integer(value: unknown, min = 0) {
  check(typeof value === "number" && Number.isSafeInteger(value) && value >= min);
  return value;
}
function bytes(value: unknown, min: number, max = min) {
  check(typeof value === "string" && value.length <= 4 * Math.ceil(max / 3));
  const b = Buffer.from(value,"base64");
  check(b.length >= min && b.length <= max && b.toString("base64") === value);
  return b;
}
export function part(p: Record<string, unknown>, max: number): Part {
  check(p);
  return {iv:bytes(p.iv,12), ct:bytes(p.ct,16,max+16)};
}
export function grant(p: Record<string, unknown>): Grant {
  check(p);
  return {userId:id(p.userId), iv:bytes(p.iv,12), ephPub:bytes(p.ephPub,32),
    proof:bytes(p.proof,64),wrappedKey:bytes(p.wrappedKey,48), encPublicKey:bytes(p.encPublicKey,32)};
}
export const b64 = (b: Buffer) => b.toString("base64");
export const pack = (p: Part) => ({iv:b64(p.iv),ct:b64(p.ct)});
export const json = (body: unknown, status = 200) => Response.json(body,{status, headers:{"Cache-Control":"private, no-store"}});

async function collections() {
  const client = await clientPromise;
  const db = client.db(undefined,{promoteBuffers:true});
  const files = db.collection<RecordDoc>("files");
  const chunks = db.collection<Chunk>("chunks");
  const pending = db.collection<Chunk>("pendingChunks");
  await Promise.all([
    files.createIndex({"access.userId":1}),
    files.createIndex({ownerId:1}),
    chunks.createIndex({fileId:1,version:1,index:1},{unique:true}),
    pending.createIndex({ownerId:1,uploadId:1,index:1},{unique:true}),
    pending.createIndex({expiresAt:1},{expireAfterSeconds:0}),
  ]);
  return {client,files,chunks,pending,locks:db.collection<{_id:string;serial:number}>("uploadLocks"),users:db.collection<UserDoc>("users")};
}
export type Store = Awaited<ReturnType<typeof collections>>;
let ready: Promise<Store> | undefined;
export function route(run: (req: Request, user: string, db: Store) => Promise<Response>) {
  return async (req: Request) => {
    try {
      const session = await requireSession();
      if (!session) return json({error:"Sign in required"},401);
      if (req.method !== "GET") {
        check(req.headers.get("content-type")?.split(";")[0] === "application/json");
        check(Number(req.headers.get("content-length") ?? 0) <= 2 * MB);
      }
      ready ??= collections().catch(e=>{ready=undefined; throw e;});
      return await run(req,session.userId,await ready);
    } catch (error) {
      if(error instanceof StorageLimit) return json({error:"Storage limit"},413);
      if(error instanceof InvalidRequest || error instanceof SyntaxError)
        return json({error:"Invalid request"},400);
      if(error instanceof Error && "code" in error && error.code===11000)
        return json({error:"Conflict"},409);
      // No stack, request data, identifiers or database messages in logs.
      console.error("File API failed",req.method,error instanceof Error && error.name.startsWith("Mongo")?"database":"internal");
      return json({error:"Service unavailable"},503);
    }
  };
}

export function metadata(p: Record<string,unknown>, ownerId: string): RecordDoc {
  const size = integer(p.size);
  check(Array.isArray(p.access) && p.access.length > 0 && p.access.length <= 256);
  const access = p.access.map(grant);
  check(new Set(access.map(g=>g.userId)).size === access.length);
  check(access.some(g=>g.userId === ownerId));
  return {_id:id(p.fileId),ownerId,version:integer(p.version,1),size,access,
    totalChunks:Math.max(1,Math.ceil(size/MB)), encName:part(p.encName as Record<string,unknown>,1024),
    signature:bytes(p.signature,64),createdAt:new Date(),changedAt:new Date()};
}

// Serialize quota decisions for a user, including concurrent browser tabs.
// Separate staging space allows a full account to rotate an existing file.
export async function reserve(db:Store, ownerId:string, size:number, staging:boolean, session:ClientSession) {
  await db.locks.updateOne({_id:ownerId},{$inc:{serial:1}},{upsert:true,session});
  const source=staging?db.pending:db.files;
  const amount=staging?{$subtract:[{$binarySize:"$ct"},16]}:"$size";
  const totals=await source.aggregate<{used:number}>([
    {$match:{ownerId}},
    {$group:{_id:null,used:{$sum:{$max:[4096,amount]}}}},
  ],{session}).next();
  enforceQuota(totals?.used??0,size);
}

// Only a complete, consecutive set of staged chunks may become visible.
export async function publish(db: Store, doc: RecordDoc, uploadId: string, session: ClientSession) {
  const {ownerId,version,_id:fileId,totalChunks,size}=doc;
  if(version===1) await reserve(db,ownerId,size,false,session);
  const filter={ownerId,version,fileId,uploadId};
  doc.hashes=[];
  let index=0;
  const cursor=db.pending.find(filter,{session}).sort({index:1}).batchSize(2);
  for await (const chunk of cursor) {
    check(chunk.expiresAt && chunk.expiresAt>new Date());
    check(chunk.index===index && index<totalChunks);
    const expected=index===totalChunks-1 ? size-index*MB : MB;
    check(chunk.ct.length===expected+16);
    doc.hashes.push(createHash("sha256").update(chunk.iv).update(chunk.ct).digest());
    await db.chunks.insertOne({fileId,version,index,ct:chunk.ct,iv:chunk.iv},{session});
    index++;
  }
  check(index===totalChunks);
  await db.pending.deleteMany(filter,{session});
}
