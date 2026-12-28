import { route, check, json, id, integer, part, MB } from "@/lib/files/store";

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
