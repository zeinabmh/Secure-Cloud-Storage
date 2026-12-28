import { route, check, id, json, metadata, publish } from "@/lib/files/store";

export const POST = route(async (req,user,db)=>{
  const p=await req.json();
  const doc=metadata(p,user);
  check(doc.version===1 && doc.access.length===1);
  const owner=await db.users.findOne({_id:user},{projection:{encPublicKey:1}});
  check(owner && owner.encPublicKey.equals(doc.access[0].encPublicKey));
  await db.client.withSession(s=>s.withTransaction(async ()=>{
    await db.files.insertOne(doc,{session:s});
    await publish(db,doc,id(p.uploadId),s);
  }));
  return json({ok:true},201);
});

