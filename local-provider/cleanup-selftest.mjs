// Self-test of the scheduled cleanup (CP-RT-001 §4 and §5) in workerd: nobody asks
// for these Circles, only their alarms run. It reads the SQLite files that workerd
// wrote, after the process has stopped. No conformance claim.
import assert from "node:assert/strict";
import {mkdtempSync,readdirSync,rmSync} from "node:fs";
import {request} from "node:http";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {setTimeout as wait} from "node:timers/promises";
import {DatabaseSync} from "node:sqlite";
import {offerFromCapabilities} from "../src/service-offer.mjs";
import {loadCapabilities} from "./server.mjs";
import {newFormation,newMember,newMessageID,signedHeaders} from "./signed-client.mjs";
import {startWorkerd} from "./workerd/launch.mjs";

const DAY=86400,origin="https://delivery.example:8443",dir=mkdtempSync(join(tmpdir(),"circlepost-cleanup-"));
const capabilities=loadCapabilities(new URL("../vendor/circlepost-spec/capabilities-core.json",import.meta.url));
const retention=capabilities.limits.minimumRetentionSeconds;
let offset=0,server;
const now=()=>Math.floor(Date.now()/1000)+offset;
const boot=async()=>{server=await startWorkerd({origin,dir,offer:offerFromCapabilities(capabilities,origin),capabilities,cleanupSeconds:1,offset:()=>offset});};
async function call(m,method,target,{body,messageID}={}){
 return new Promise((done,fail)=>{
  const req=request({host:"127.0.0.1",port:server.port,agent:false,method,path:target,setHost:false,
   headers:["Host","delivery.example:8443",...(method==="GET"?[]:["Content-Length",String(body?.length??0)]),...signedHeaders(origin,m,{method,target,body,messageID,created:now()}).flat()]},res=>{
   const chunks=[];res.on("data",c=>chunks.push(c));res.on("end",()=>done({status:res.statusCode,body:JSON.parse(Buffer.concat(chunks))}));});
  req.on("error",fail);req.end(body);
 });
}
async function circle({active=true,messages=0,leave=false}){
 const members=[newMember(),newMember()],f=newFormation(origin,members,now()),path="/v1/formations/"+f.formationID;
 const r=await call(members[0],"PUT",path,{body:f.body});assert.equal(r.status,201);
 const c={id:r.body.circleID,path:"/v1/circles/"+r.body.circleID,members};
 if(active)for(const m of members)await call(m,"POST",path+"/activation",{body:f.confirmation});
 for(let i=0;i<messages;i++)assert.equal((await call(members[0],"POST",c.path+"/messages?atHead="+i,{body:Buffer.from("m"+i),messageID:newMessageID(now())})).status,201);
 if(leave)assert.equal((await call(members[0],"POST",c.path+"/leave")).body.state,"closed");
 return c;
}
const files=name=>readdirSync(join(dir,"objects",name)).filter(f=>f.endsWith(".sqlite")).map(f=>join(dir,"objects",name,f));
function inspect(){
 const read=(file,f)=>{const db=new DatabaseSync(file);try{return f((q)=>db.prepare(q).all());}finally{db.close();}};
 const objects=files("circles").map(file=>read(file,q=>q("SELECT name FROM sqlite_master WHERE name='circle_meta'").length
  ?{id:q("SELECT circle_id AS id FROM circle_meta")[0]?.id,messages:q("SELECT count(*) AS n FROM messages")[0].n,members:q("SELECT count(*) AS n FROM members")[0].n,nonces:q("SELECT count(*) AS n FROM request_nonces")[0].n}:null)).filter(Boolean);
 const live=files("namespace").map(file=>read(file,q=>q("SELECT name FROM sqlite_master WHERE name='circle_records'").length?q("SELECT circle_id AS id FROM circle_records").map(r=>r.id):null)).find(Boolean);
 return {of:c=>objects.find(o=>o.id===c.id),live,empty:objects.filter(o=>o.id===undefined)};
}
/** Lets time pass while the service is down, runs only alarms, and looks at the files. */
async function later(seconds){
 await server.close();offset+=seconds;await boot();await wait(3000);await server.close();
 const seen=inspect();await boot();return seen;
}
try{
 await boot();
 const kept=await circle({messages:3}),pending=await circle({active:false}),left=await circle({messages:1,leave:true});
 let seen=await later(60);
 assert.deepEqual([kept,pending,left].map(c=>seen.live.includes(c.id)),[true,true,true]);
 assert.equal(seen.of(kept).messages,3);assert.ok(seen.of(kept).nonces>0);
 // A formation that nobody finished ends after its window.
 seen=await later(DAY+301);
 assert.deepEqual([kept,pending,left].map(c=>seen.live.includes(c.id)),[true,false,true]);
 assert.equal(seen.of(kept).nonces,0);assert.equal(seen.of(kept).messages,3);
 assert.equal(seen.empty.length,1);
 // Messages end with the retention, and a closed Circle ends as a whole.
 seen=await later(retention-DAY);
 assert.deepEqual(seen.live,[kept.id]);
 assert.deepEqual(seen.of(kept),{id:kept.id,messages:0,members:2,nonces:0});
 assert.deepEqual(seen.empty.map(({messages,members,nonces})=>[messages,members,nonces]),[[0,0,0],[0,0,0]]);
 // The Circle that is still active goes on after the gap.
 const head=await call(kept.members[1],"GET",kept.path+"/head");
 assert.deepEqual([head.status,head.body.head,head.body.retentionFloor],[200,"3","4"]);
 assert.equal((await call(left.members[1],"GET",left.path+"/head")).status,401);
 console.log(JSON.stringify({kind:"CIRCLEPOST_CLEANUP_SELFTEST",conformance:"NOT_RUN",deployment:"NONE"}));
}finally{await server?.close();rmSync(dir,{recursive:true,force:true});}
