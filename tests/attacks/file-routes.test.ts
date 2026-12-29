import {vi,expect,it} from "vitest";
import * as files from "@/app/api/files/route";
import * as chunks from "@/app/api/chunks/route";
import * as revoke from "@/app/api/revoke/route";
import { enforceQuota, QUOTA, StorageLimit } from "@/lib/files/store";
import { listFiles, errorText } from "@/lib/files/client";

vi.mock("@/lib/db",()=>({default:Promise.resolve(null)}));
vi.mock("@/lib/auth/session",()=>({requireSession:async()=>null}));

it("rejects unauthenticated requests on every file route before reading the body",async()=>{
  for(const handler of [files.GET,files.PATCH,files.POST,chunks.GET,chunks.POST,chunks.DELETE,revoke.POST]){
    expect((await handler(new Request("https://example.invalid"))).status).toBe(401);
  }
});
it("enforces the quota including tiny files",()=>{
  expect(()=>enforceQuota(0,QUOTA)).not.toThrow();
  expect(()=>enforceQuota(0,QUOTA+1)).toThrow(StorageLimit);
  expect(()=>enforceQuota(QUOTA-1,0)).toThrow(StorageLimit);
});
it.each([401,409,413,429,503])("keeps service failure %i separate from integrity",async status=>{
  vi.stubGlobal("fetch",async()=>new Response(null,{status}));
  try {
    const msg=await listFiles().catch(errorText);
    expect(typeof msg).toBe("string");
    expect(msg).not.toContain("Blocked");
  } finally {vi.unstubAllGlobals();}
});
it("hides other members' emails and keys from a reader who isn't the owner",async()=>{
  const [owner,reader,other]=["owner","reader","other"].map((name,i)=>({_id:name,email:name+"@example.invalid",
    encPublicKey:Buffer.alloc(32,10+i),signPublicKey:Buffer.alloc(32,20+i)}));
  const part={iv:Buffer.alloc(12),ct:Buffer.alloc(17)};
  const file={_id:"file",ownerId:owner._id,version:1,size:1,totalChunks:1,changedAt:new Date(),encName:part,
    signature:Buffer.alloc(64),access:[owner,reader,other].map(u=>({userId:u._id,encPublicKey:u.encPublicKey,
      iv:part.iv,ephPub:Buffer.alloc(32),wrappedKey:Buffer.alloc(48),proof:Buffer.alloc(64)}))};
  // Returns every user whatever the query asks for, so only the route's own check can hide them.
  const collection=(name:string)=>({createIndex:async()=>"",find:()=>{
    const rows={toArray:async()=>name==="users"?[owner,reader,other]:[file],sort:()=>rows};
    return rows;
  }});
  let userId=reader._id;
  vi.resetModules();
  vi.doMock("@/lib/db",()=>({default:Promise.resolve({db:()=>({collection})})}));
  vi.doMock("@/lib/auth/session",()=>({requireSession:async()=>({userId})}));
  const {GET}=await import("@/app/api/files/route");
  const list=async()=>(await GET(new Request("https://example.invalid"))).text();

  const seen=await list();
  expect(JSON.parse(seen)).toMatchObject([{fileId:"file",ownerEmail:owner.email,members:[]}]);
  for(const secret of [other.email,other.encPublicKey.toString("base64"),other.signPublicKey.toString("base64")])
    expect(seen).not.toContain(secret);

  // The owner does get them, so the check above isn't passing on missing data.
  userId=owner._id;
  const [owned]=JSON.parse(await list());
  expect(owned.members).toHaveLength(3);
  expect(owned.members[2].account.email).toBe(other.email);
});
