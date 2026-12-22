// Shared set-up of boundaries-selftest.mjs and request-cases-selftest.mjs: runs the store in the runtime of
// CIRCLEPOST_LOCAL_RUNTIME (node by default) through boundary-host.mjs, and
// signs with the independent signer of signed-client.mjs. TEST ENTRY ONLY.
import assert from "node:assert/strict";
import {mkdirSync,mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {newFormation,newID,newMember,newMessageID,signedHeaders} from "./signed-client.mjs";

export const runtime=process.env.CIRCLEPOST_LOCAL_RUNTIME??"node";
export const LAST_SECOND=253402300799,SHORTEST=86461;
const LAST_FORMATION=253402213798;

async function startNode(){
 const {BoundaryHost}=await import("./boundary-host.mjs"),{openStorage}=await import("./node-storage.mjs");
 let storage=null;
 const host=new BoundaryHost(async()=>{storage?.close();return storage=openStorage(":memory:");});
 return {run:operation=>host.run(operation),async stop(){storage?.close();}};
}
async function startWorkerd(){
 const {build}=await import("esbuild"),{serve,COMPATIBILITY_DATE}=await import("./workerd/launch.mjs");
 const dir=mkdtempSync(join(tmpdir(),"circlepost-boundaries-")),config=join(dir,"workerd.capnp"),state=join(dir,"objects");
 mkdirSync(state);
 await build({entryPoints:[fileURLToPath(new URL("./workerd/boundary-worker.mjs",import.meta.url))],outfile:join(dir,"worker.js"),
  bundle:true,format:"esm",target:"es2022",external:["cloudflare:workers"],logLevel:"error"});
 writeFileSync(config,`@0xd2f1a7c35be84961;
using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "boundaries", worker = .boundaries),
    (name = "objects", disk = (path = ${JSON.stringify(state)}, writable = true)),
  ],
  sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "boundaries")],
);
const boundaries :Workerd.Worker = (
  modules = [(name = "worker.js", esModule = embed "worker.js")],
  compatibilityDate = "${COMPATIBILITY_DATE}",
  durableObjectNamespaces = [(className = "BoundaryObject", uniqueKey = "boundaries", enableSql = true)],
  durableObjectStorage = (localDisk = "objects"),
  bindings = [(name = "BOUNDARIES", durableObjectNamespace = "BoundaryObject")],
);
`);
 const started=serve(config,line=>console.error(line)),base="http://127.0.0.1:"+await started.port;
 return {
  async run(operation){
   const r=await fetch(base,{method:"POST",body:JSON.stringify(operation)});
   assert.equal(r.status,200,operation.op);
   return r.json();
  },
  async stop(){
   const stopped=new Promise(done=>started.process.once("exit",done));
   started.process.kill("SIGTERM");await stopped;
   rmSync(dir,{recursive:true,force:true});
  }};
}

/** Starts the runtime for a Delivery Service at `origin`. */
export async function startStore(origin){
 const {run,stop}=await (runtime==="workerd"?startWorkerd():startNode());
 function signed(member,now,method,target,{body,messageID,created=now,expires=Math.min(created+120,LAST_SECOND)}={}){
  return {method,target,body:Buffer.from(body??"").toString("base64"),
   headers:[["Host",new URL(origin).host],...(body?[["Content-Length",String(Buffer.byteLength(body))]]:[]),
    ...signedHeaders(origin,member,{method,target,body,messageID,created,expires})]};
 }
 const offer=retentionSeconds=>({origin,retentionSeconds,maxRetainedMessages:1000,maxRetainedPayloadBytes:1048576,
  dataRequestsPerMemberPerMinute:60,controlRequestsPerMemberPerMinute:60,newAppendsPerMemberPerDay:1000,maxLiveCircles:10});
 async function sql(...statements){
  const r=await run({op:"sql",statements});
  assert.ok(r.rows,r.error);
  return r.rows;
 }
 /** A first provision at `now` of a new Circle. `chosen` can fix its members and CircleID. */
 async function provision(now,retentionSeconds,{members=[newMember(),newMember()],circleID=newID()}={}){
  const formation=newFormation(origin,members,now);
  await run({op:"reserve",scope:{circleID,formationID:formation.formationID,offer:offer(retentionSeconds)}});
  const result=await run({op:"provision",now,request:signed(members[0],now,"PUT","/v1/formations/"+formation.formationID,{body:formation.body})});
  return {members,formation,result,path:"/v1/circles/"+circleID};
 }
 /** An active Circle at `now`, or as late as a formation is possible. */
 async function active(now,retentionSeconds=SHORTEST,chosen){
  const at=Math.min(now,LAST_FORMATION),{members,formation,result,path}=await provision(at,retentionSeconds,chosen);
  assert.equal(result.status,201,JSON.stringify(result));
  assert.ok((await run({op:"open"})).opened);
  const call=(member,second,method,target,options)=>run({op:"request",now:second,request:signed(member,second,method,target,options)});
  let last;for(const m of members)last=await call(m,at,"POST","/v1/formations/"+formation.formationID+"/activation",{body:formation.confirmation});
  assert.equal(last.body.state,"active",JSON.stringify(last.body));
  return {members,at,
   head:(second,options)=>call(members[0],second,"GET",path+"/head",options),
   fetch:(second,after,limit)=>call(members[0],second,"GET",path+"/messages?after="+after+(limit===undefined?"":"&limit="+limit)),
   append:(second,atHead,messageID=newMessageID(second))=>call(members[0],second,"POST",path+"/messages?atHead="+atHead,{body:"x",messageID}),
   leave:(second,member)=>call(member,second,"POST",path+"/leave"),
   rotate:(second,member,keyID,body)=>call(member,second,"PUT",path+"/members/"+member.memberID+"/authorization-key-rotations/"+keyID,{body})};
 }
 return {run,stop,sql,provision,active};
}
