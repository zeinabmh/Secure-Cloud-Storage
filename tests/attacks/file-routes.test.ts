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
