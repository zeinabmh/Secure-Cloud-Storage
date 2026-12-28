import { expect, it, vi } from "vitest";
import { DELETE, POST } from "@/app/api/chunks/route";
import { QUOTA } from "@/lib/files/store";

const mock=vi.hoisted(()=>({
  count:vi.fn(),insertOne:vi.fn(),deleteMany:vi.fn(),total:vi.fn(),user:crypto.randomUUID(),
}));
vi.mock("@/lib/auth/session",()=>({requireSession:async()=>({userId:mock.user})}));
vi.mock("@/lib/auth/rateLimit",()=>({recordEvent:mock.count}));
vi.mock("@/lib/db",()=>({default:Promise.resolve({
  db:()=>({collection:()=>({
    createIndex:vi.fn(),findOne:async()=>null,updateOne:vi.fn(),
    aggregate:()=>({next:mock.total}),insertOne:mock.insertOne,deleteMany:mock.deleteMany,
  })}),
  withSession:(fn:(s:unknown)=>unknown)=>fn({withTransaction:(work:()=>unknown)=>work()}),
})}));
const body={fileId:crypto.randomUUID(),version:1,index:0,uploadId:crypto.randomUUID(),
  iv:Buffer.alloc(12).toString("base64"),ct:Buffer.alloc(17).toString("base64")};
const req=(method="POST")=>new Request("http://localhost/api/chunks",{method,
  headers:{"content-type":"application/json"},body:JSON.stringify(body)});

it("limits each owner before staging and scopes cleanup to that owner",async()=>{
  mock.count.mockResolvedValueOnce(181).mockResolvedValue(1);
  expect((await POST(req())).status).toBe(429);
  expect(mock.count).toHaveBeenCalledWith("chunk:"+mock.user,1);
  mock.total.mockResolvedValueOnce({used:QUOTA}).mockResolvedValue(null);
  expect((await POST(req())).status).toBe(413);
  expect(mock.insertOne).not.toHaveBeenCalled();
  expect((await POST(req())).status).toBe(200);
  expect(mock.insertOne).toHaveBeenCalledTimes(1);
  expect((await DELETE(req("DELETE"))).status).toBe(200);
  expect(mock.deleteMany).toHaveBeenCalledWith({ownerId:mock.user,uploadId:body.uploadId});
});

it("does not expose database details in logs or responses",async()=>{
  const log=vi.spyOn(console,"error").mockImplementation(()=>{});
  try {
    mock.count.mockRejectedValueOnce(new Error("private database details"));
    const result=await POST(req());
    expect(result.status).toBe(503);
    expect(await result.text()).not.toContain("private");
    expect(log).toHaveBeenCalledWith("File API failed","POST","internal");
  } finally {log.mockRestore();}
});
