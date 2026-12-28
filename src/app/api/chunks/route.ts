import { route, check, json, id, integer, part, pack, MB } from "@/lib/files/store";

export const GET = route(async (req,user,db)=>{
  const q=new URL(req.url).searchParams;
  const fileId=id(q.get("fileId"));
  const version=integer(Number(q.get("version")),1);
  check(q.has("index"));
  const index=integer(Number(q.get("index")));
  const file=await db.files.findOne({_id:fileId,version,"access.userId":user});
  if(!file) return json({error:"Access unavailable"},403);
  check(index<file.totalChunks);
  const chunk=await db.chunks.findOne({fileId,version,index});
  if(!chunk) return json({error:"Missing chunk"},422);
  return json(pack(chunk));
});

export const POST = route(async (req,user,db)=>{
  const p=await req.json();
  const fileId=id(p.fileId), version=integer(p.version,1);
  const existing=await db.files.findOne({_id:fileId});
  if(existing) check(existing.ownerId===user && existing.access.some(g=>g.userId===user) && version===existing.version+1);
  else check(version===1);
  await db.pending.insertOne({ownerId:user,fileId,version,index:integer(p.index),
    uploadId:id(p.uploadId),...part(p,MB),expiresAt:new Date(Date.now()+3600000)});
  return json({ok:true});
});
