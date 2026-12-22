// Unsigned routing self-test of the local provider harness over real loopback HTTP.
// It checks the adapter and the fail-closed edges only; the signed paths are
// exercised by signed-selftest.mjs and by CirclePost-SDK scripts/circle-s04-interop.sh.
import assert from "node:assert/strict";
import {mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createProvider,listen,listenControl,loadCapabilities} from "./server.mjs";

const capabilities=loadCapabilities(new URL("../vendor/circlepost-spec/capabilities-core.json",import.meta.url));
const dir=mkdtempSync(join(tmpdir(),"circlepost-s04-selftest-"));
const origin="https://delivery.example:8443";
const seen=[];
const provider=createProvider({origin,dir,capabilities});
const {server,port}=await listen(provider,{log:e=>seen.push(e)});
const base="http://127.0.0.1:"+port;
const circle="TRjm85alm3_OKH87tozdHg",formation="AAECAwQFBgcICQoLDA0ODw";
async function call(method,target,init={}){
 const r=await fetch(base+target,{method,...init});
 return {status:r.status,headers:r.headers,body:await r.json()};
}
try{
 const discovery=await call("GET","/v1/capabilities");
 assert.equal(discovery.status,200);
 assert.deepEqual(discovery.body,capabilities);
 assert.equal(discovery.headers.get("cache-control"),"no-store");
 assert.throws(()=>createProvider({origin:"http://insecure.example",dir,capabilities}),"offer origin must be https");

 const unknown=await call("GET","/v1/circles/"+circle+"/head");
 assert.equal(unknown.status,401);
 // CP-AP-001 §15 step 2: missing proof is authentication_required for every
 // Circle, so an unsigned request does not learn whether this one exists.
 assert.equal(unknown.body.code,"circlepost.authentication_required");
 assert.equal(unknown.headers.get("www-authenticate"),'CirclePost-Signature realm="circlepost-v1"');

 // Unsigned first provision: refused before any custody is reserved.
 const unsigned=await call("PUT","/v1/formations/"+formation,{headers:{"content-type":"application/json"},body:"{}"});
 assert.equal(unsigned.status,401);
 assert.equal((await call("POST","/v1/formations/"+formation+"/activation",{headers:{"content-type":"application/json"},body:"{}"})).status,401,"still no formation record");
 // Formation operations are not served under /v1/circles/{id}.
 assert.equal((await call("PUT","/v1/circles/"+circle,{headers:{"content-type":"application/json"},body:"{}"})).status,404);

 assert.equal((await call("GET","/v1/circles/not-an-id/head")).status,400);
 assert.equal((await call("GET","/v1/circles/"+circle+"/messages?after=01")).status,400);
 assert.equal((await call("POST","/v1/circles/"+circle+"/receipts")).body.code,"circlepost.resource_not_found");
 assert.equal((await call("GET","/v1/circles/"+circle+"/welcomes")).body.code,"circlepost.resource_not_found");
 const push=await call("DELETE","/v1/circles/"+circle+"/push-subscriptions/"+circle);
 assert.deepEqual([push.status,push.body.code],[401,"circlepost.authentication_required"]);
 assert.equal((await call("GET","/v2/anything")).status,404);
 assert.equal(seen.length,11);

 // Restart drops every execution and reopens the same files.
 provider.restart();
 assert.equal((await call("GET","/v1/circles/"+circle+"/head")).status,401,"custody state survives restart");
 assert.equal(seen.length,12);

 // Test control: loopback only, separate listener, clock only moves forward.
 let offset=0,restarts=0;
 const ctl=await listenControl({restart:()=>{restarts++;},advance:n=>(offset+=n),now:()=>1000+offset});
 const cbase="http://127.0.0.1:"+ctl.port;
 const post=async(path,body)=>{const r=await fetch(cbase+path,{method:"POST",body:body&&JSON.stringify(body)});return {status:r.status,body:await r.json()};};
 try{
  assert.deepEqual((await post("/clock",{advanceSeconds:90})).body,{offset:90,now:1090});
  assert.equal((await post("/clock",{advanceSeconds:-1})).status,400);
  assert.equal((await post("/restart")).body.restarted,true);
  assert.equal(restarts,1);
  assert.equal((await post("/v1/capabilities")).status,404,"no CirclePost route on the control listener");
 }finally{ctl.server.close();}
 console.log(JSON.stringify({kind:"S04_LOCAL_PROVIDER_ROUTING_SELFTEST",node:process.version,checks:seen.length,control:"clock+restart",
  signedPaths:"NOT_RUN_HERE (see signed-selftest.mjs)",conformance:"NOT_RUN"}));
}finally{
 server.close();provider.close();rmSync(dir,{recursive:true,force:true});
}
