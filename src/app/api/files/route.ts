import { certificateToJson } from "@/lib/auth/certificate";
import { route, check, id, json, pack, b64, metadata, publish, grant, integer } from "@/lib/files/store";

export const GET = route(async (_req,user,db)=>{
  const docs=await db.files.find({"access.userId":user}).sort({changedAt:-1}).toArray();
  const ids=new Set(docs.flatMap(d=>d.ownerId===user ? d.access.map(g=>g.userId) : [d.ownerId]));
  const users=await db.users.find({_id:{$in:[...ids]}},{projection:{email:1,signPublicKey:1,encPublicKey:1,certificate:1}}).toArray();
  const byId=new Map(users.map(u=>[u._id,u]));
  return json(docs.map(d=>{
    const owner=byId.get(d.ownerId);
    const mine=d.access.find(g=>g.userId===user)!;
    return {fileId:d._id,version:d.version,ownerId:d.ownerId,size:d.size,totalChunks:d.totalChunks,
      hashes:d.hashes?.map(b64),changedAt:d.changedAt,encName:pack(d.encName),signature:b64(d.signature),
      ownerEmail:owner?.email,encPublicKey:owner && b64(owner.encPublicKey),signPublicKey:owner && b64(owner.signPublicKey),
      ownerCertificate:certificateToJson(owner?.certificate),
      wrapped:{iv:b64(mine.iv),ephPub:b64(mine.ephPub),wrappedKey:b64(mine.wrappedKey)},
      members:d.ownerId===user ? d.access.map(g=>{
        // Current account keys, so the owner can check them before rotating.
        const u=byId.get(g.userId);
        return {userId:g.userId,proof:b64(g.proof),encPublicKey:b64(g.encPublicKey),
          account:u && {email:u.email,encPublicKey:b64(u.encPublicKey),signPublicKey:b64(u.signPublicKey),
            certificate:certificateToJson(u.certificate)}};
      }) : []};
  }));
});

export const POST = route(async (req,user,db)=>{
  const p=await req.json();
  const doc=metadata(p,user);
  check(doc.version===1 && doc.access.length===1);
  const owner=await db.users.findOne({_id:user},{projection:{encPublicKey:1}});
  check(owner && owner.encPublicKey.equals(doc.access[0].encPublicKey));
  await db.client.withSession(s=>s.withTransaction(async ()=>{
    await publish(db,doc,id(p.uploadId),s);
    await db.files.insertOne(doc,{session:s});
  }));
  return json({ok:true},201);
});

// Adapter for the existing share dialog. Store the exact confirmed recipient key.
export const PATCH = route(async(req,user,db)=>{
  const p=await req.json();
  const entry=grant(p.entry);
  const recipient=await db.users.findOne({_id:entry.userId},{projection:{encPublicKey:1}});
  check(recipient && recipient.encPublicKey.equals(entry.encPublicKey));
  const result=await db.files.updateOne({_id:id(p.fileId),ownerId:user,version:integer(p.version,1),
    $and:[{"access.userId":user},{"access.userId":{$ne:entry.userId}}],"access.255":{$exists:false}},
    {$push:{access:entry}});
  if(!result.modifiedCount) return json({error:"Already shared or changed"},409);
  return json({ok:true});
});

// Deletes a file for everyone. The owner check is part of the delete itself, and
// an unknown file gets the same answer as someone else's.
export const DELETE = route(async(req,user,db)=>{
  const fileId=id((await req.json()).fileId);
  const deleted=await db.client.withSession(s=>s.withTransaction(async()=>{
    const {deletedCount}=await db.files.deleteOne({_id:fileId,ownerId:user},{session:s});
    if(!deletedCount) return false;
    await db.chunks.deleteMany({fileId},{session:s});
    await db.pending.deleteMany({ownerId:user,fileId},{session:s});
    return true;
  }));
  return deleted ? json({ok:true}) : json({error:"Access unavailable"},403);
});
