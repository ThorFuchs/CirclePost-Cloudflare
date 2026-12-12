// Fail-closed Worker and Durable Object scaffold. Moved here from the
// CirclePost-Spec design suites (CP-E01): these assertions test this
// implementation, not the specification. No storage, no deployment.
import assert from "node:assert/strict";
import {test} from "node:test";
import worker,{CircleDurableObject} from "../src/index.ts";
const tripwire=new Proxy({},{get(_t,k){throw new Error("unexpected environment/storage lookup: "+String(k));}});
const O="https://delivery.example";
test("unassigned Welcome routes: 404 before any lookup, body unread",async()=>{
 const expected={type:"about:blank",title:"Resource not found.",status:404,code:"circlepost.resource_not_found"};let n=0;
 for(const id of ["missing","AAAAAAAAAAAAAAAAAAAAAA","malformed-id"])for(const suffix of ["","/","?after=0&limit=2"])for(const method of ["GET","HEAD","POST","PUT","DELETE","PATCH","OPTIONS"]){
  const request=new Request(O+"/v1/circles/"+id+"/welcomes"+suffix,{method,headers:{"CirclePost-Member-ID":"m","Signature-Input":"x","Signature":"x"},...(["GET","HEAD"].includes(method)?{}:{body:"unparsed"})});
  const r=await worker.fetch(request,tripwire);assert.equal(r.status,404);assert.equal(r.headers.get("content-type"),"application/problem+json");assert.equal(r.headers.get("cache-control"),"no-store");
  assert.deepEqual(await r.json(),expected);assert.equal(request.bodyUsed,false);n++;
 }
 assert.equal(n,63);
});
test("unassigned receipt and cursor families: 404",async()=>{
 for(const s of ["receipts","delivery-receipts","read-receipts","endpoint-receipts","acknowledgements","acks","cursors","read-markers"]){
  const r=await worker.fetch(new Request(O+"/v1/circles/c/"+s),tripwire);assert.equal(r.status,404);assert.equal((await r.json()).code,"circlepost.resource_not_found");
 }
});
test("assigned routes fail closed with 501; no challenge",async()=>{
 for(const p of ["/v1/capabilities","/v1/circles/c/head","/v1/circles/c/messages","/v1/formations/f"]){
  const r=await worker.fetch(new Request(O+p),tripwire);assert.equal(r.status,501);assert.equal(r.headers.get("www-authenticate"),null);assert.equal(r.headers.get("cache-control"),"no-store");
  assert.equal((await r.json()).code,"circlepost.reference_provider_incomplete");
 }
 const other=await worker.fetch(new Request(O+"/elsewhere"),tripwire);assert.equal(other.status,404);assert.equal((await other.json()).code,"circlepost.route_not_found");
});
test("direct Durable Object fails closed without storage access",async()=>{
 const o=new CircleDurableObject(tripwire,tripwire);const r=await o.fetch(new Request(O+"/v1/circles/c/head"));
 assert.equal(r.status,501);assert.equal(r.headers.get("cache-control"),"no-store");assert.equal((await r.json()).code,"circlepost.reference_provider_incomplete");
});
test("health reports not-conformant",async()=>{
 const r=await worker.fetch(new Request(O+"/healthz"),tripwire);assert.equal((await r.json()).status,"not-conformant");
});
