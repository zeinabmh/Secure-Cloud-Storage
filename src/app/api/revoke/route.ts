import { route,metadata,check,id,publish,json } from "@/lib/files/store";

export const POST=route(async(req,user,db)=>{
  const p=await req.json();
  const doc=metadata(p,user);
  check(Array.isArray(p.removed) && p.removed.length>0 && p.removed.length<=256);
  const removed=new Set<string>(p.removed.map(id));
  check(removed.size===p.removed.length && !removed.has(user) && doc.version>1);
  await db.client.withSession(s=>s.withTransaction(async()=>{
    const filter={_id:doc._id,ownerId:user,version:doc.version-1,"access.userId":user};
    const old=await db.files.findOne(filter,{session:s});
    check(old && old.size===doc.size);
    // A concurrent share must not silently disappear during rotation.
    // Everyone who loses access has to be named.
    const keep=old.access.filter(g=>!removed.has(g.userId));
    check(old.access.length-keep.length===removed.size && keep.length===doc.access.length);
    for(const prior of keep) {
      const next=doc.access.find(g=>g.userId===prior.userId);
      check(next && next.encPublicKey.equals(prior.encPublicKey));
    }
    await publish(db,doc,id(p.uploadId),s);
    const result=await db.files.replaceOne(filter,{...doc,createdAt:old.createdAt},{session:s});
    check(result.modifiedCount===1);
    await db.chunks.deleteMany({fileId:doc._id,version:old.version},{session:s});
  }));
  return json({ok:true});
});
