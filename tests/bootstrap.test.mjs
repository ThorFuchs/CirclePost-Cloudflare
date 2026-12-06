import test from "node:test";
import assert from "node:assert/strict";
import worker,{CircleDurableObject} from "../src/index.ts";
const env=new Proxy({}, {get(){throw Error("binding access forbidden");}});
const state=new Proxy({}, {get(){throw Error("storage access forbidden");}});
const origin="https://bootstrap.example.invalid";
const send=(path,method="GET")=>worker.fetch(new Request(origin+path,{
 method,headers:{"X-Forwarded-Host":"forged.invalid","X-CDA-Trusted":"true","Authorization":"forged"},
 ...(method==="POST"?{body:"synthetic-not-an-envelope"}:{})
}),env);
test("health never advertises conformance or capabilities",async()=>{
 const r=await send("/healthz");assert.equal(r.status,200);
 assert.deepEqual(await r.json(),{service:"Circle Delivery API",implementation:"Cloudflare reference scaffold",status:"not-conformant"});
});
for(const [method,path,status] of [
 ["GET","/v1",501],["GET","/v1/capabilities",501],["POST","/v1/circles",501],
 ["POST","/v1/circles/AAAAAAAAAAAAAAAAAAAAAA/messages?atHead=0",501],
 ["GET","/v1/circles/AAAAAAAAAAAAAAAAAAAAAA/messages?after=0",501],
 ["POST","/v1/circles/AAAAAAAAAAAAAAAAAAAAAA/welcomes",404],
 ["GET","/v1/circles/AAAAAAAAAAAAAAAAAAAAAA/receipts",404],
 ["POST","/v1/circles/AAAAAAAAAAAAAAAAAAAAAA/acks",404],
 ["GET","/v1/circles/AAAAAAAAAAAAAAAAAAAAAA/cursors",404],
 ["POST","/internal/relay",404],["POST","/internal/c03-4c3-probe",404],
 ["POST","/genesis",404],["POST","/increment",404],["GET","/inspect",404],
 ["POST","/healthz",404]
]){
 test(method+" "+path+" remains denied",async()=>{
  const r=await send(path,method);assert.equal(r.status,status);
  assert.equal(r.headers.get("cache-control"),"no-store");
  assert.equal(r.headers.get("content-type"),"application/problem+json");
  assert.equal((await r.json()).status,status);
 });
}
test("disabled Circle class never touches supplied storage",async()=>{
 const obj=new CircleDurableObject(state,env);
 const r=await obj.fetch(new Request(origin+"/internal/relay",{method:"POST",body:"forged"}));
 assert.equal(r.status,501);assert.equal(r.headers.get("cache-control"),"no-store");
});
