// Checks a trial deployment over its public address. Synthetic members and
// payloads, no MLS. Every finding is printed; the exit status is 1 if a check
// failed. No conformance claim.
//   node trial/check.mjs --origin https://NAME.SUBDOMAIN.workers.dev [--state FILE] [--connect http://127.0.0.1:PORT]
// With --state, the first run leaves a Circle and the second run, after the
// Worker was deployed again, checks that it survived.
import assert from "node:assert/strict";
import {existsSync,readFileSync,writeFileSync} from "node:fs";
import {createPrivateKey} from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import {newFormation,newID,newMember,newMessageID,signedHeaders} from "../local-provider/signed-client.mjs";

const arg=name=>{const i=process.argv.indexOf("--"+name);return i>0?process.argv[i+1]:undefined;};
const origin=arg("origin"),at=new URL(arg("connect")??origin),state=arg("state"),host=new URL(origin).host;
const now=()=>Math.floor(Date.now()/1000);
const times=[];let failed=0,passed=0;
function send(method,target,headers=[],body,{framing}={}){
 const from=performance.now();
 return new Promise((done,fail)=>{
  const sized=framing==="chunked"?["Transfer-Encoding","chunked"]:body||method!=="GET"?["Content-Length",String(body?.length??0)]:[];
  const req=(at.protocol==="https:"?https:http).request({host:at.hostname,port:at.port||undefined,method,path:target,setHost:false,
   headers:["Host",host,...sized,...headers.flat()]},res=>{
   const chunks=[];
   res.on("data",c=>chunks.push(c));
   res.on("end",()=>{
    times.push(performance.now()-from);
    const text=Buffer.concat(chunks).toString("utf8");
    let value={};try{value=JSON.parse(text);}catch{}
    done({status:res.statusCode,headers:res.headers,body:value,text,code:value.code?.replace("circlepost.","")});
   });
  });
  req.setTimeout(30000,()=>req.destroy(Error("timeout")));
  req.on("error",fail);req.end(body);
 });
}
const call=(member,method,target,{body,messageID,framing,...signature}={})=>
 send(method,target,signedHeaders(origin,member,{method,target,body,messageID,created:now(),...signature}),body,{framing});
const refused=(r,status,code)=>assert.deepEqual([r.status,r.code??r.text.slice(0,60)],[status,code]);
async function check(name,run){
 try{const note=await run();passed++;console.log("ok    "+name+(note?": "+note:""));}
 catch(e){failed++;console.log("FAIL  "+name+": "+String(e.message).replace(/\s+/g," ").slice(0,300));}
}
async function open(count){
 const members=Array.from({length:count},newMember),f=newFormation(origin,members,now()),path="/v1/formations/"+f.formationID;
 const r=await call(members[0],"PUT",path,{body:f.body});assert.equal(r.status,201,r.text);
 let last;for(const m of members)last=await call(m,"POST",path+"/activation",{body:f.confirmation});
 assert.equal(last.body.state,"active",last.text);
 return {members,circle:"/v1/circles/"+r.body.circleID};
}
const append=(c,m,n,payload,messageID=newMessageID(now()),more)=>call(m,"POST",c.circle+"/messages?atHead="+n,{body:payload,messageID,...more});

if(state&&existsSync(state)){
 const s=JSON.parse(readFileSync(state,"utf8"));
 const members=s.members.map(m=>({...m,privateKey:createPrivateKey({key:Buffer.from(m.pkcs8,"base64"),format:"der",type:"pkcs8"})}));
 await check("the Circle survived a new deployment",async()=>{
  const r=await call(members[0],"GET",s.circle+"/messages?after=0");
  assert.equal(r.status,200,r.text);assert.deepEqual(r.body.messages.slice(0,s.messages.length).map(m=>[m.sequence,m.payload]),s.messages);
  refused(await send("GET",s.replay.target,s.replay.headers),401,"nonce_replayed");
  assert.equal((await append(s,members[1],r.body.headAtRead,Buffer.from("after"))).status,201);
 });
}else{
 await check("discovery",async()=>{
  const r=await send("GET","/v1/capabilities");
  assert.equal(r.status,200,r.text);assert.equal(r.headers["cache-control"],"no-store");
  assert.equal(r.headers.etag,undefined);
  return Object.keys(r.headers).join(", ");
 });
 const c=await open(3),[alice,bob,carol]=c.members,head=c.circle+"/head";
 const fresh=()=>signedHeaders(origin,alice,{method:"GET",target:head,created:now()});
 await check("signed read, replay, no proof",async()=>{
  const h=fresh();assert.equal((await send("GET",head,h)).body.head,"0");
  refused(await send("GET",head,h),401,"nonce_replayed");
  const none=await send("GET",head);refused(none,401,"authentication_required");
  assert.match(none.headers["www-authenticate"],/CirclePost-Signature/);
 });
 // What reaches the verifier? A rewritten target must not become a valid one.
 for(const [target,expected] of [["/v1/./capabilities",400],["/v1//capabilities",400],["/v1/x/../capabilities",400],["/v1/%63apabilities",400],["/v1/capabilities?",400],["/v1/capabilities/",404]]){
  await check("target "+target,async()=>{const r=await send("GET",target);assert.equal(r.status,expected,r.status+" "+r.text.slice(0,80));});
 }
 for(const name of ["CirclePost-Member-ID","Signature-Input","Signature"]){
  await check("second line of "+name,async()=>{const h=fresh();refused(await send("GET",head,[...h,h.find(([n])=>n===name)]),401,"authentication_failed");});
 }
 const signedAppend=()=>signedHeaders(origin,alice,{method:"POST",target:c.circle+"/messages?atHead=0",body:Buffer.from("x"),messageID:newMessageID(now()),created:now()});
 for(const [name,status,code] of [["Content-Type",400,"invalid_request"],["Content-Digest",401,"authentication_failed"],["CirclePost-Message-ID",401,"authentication_failed"]]){
  await check("second line of "+name,async()=>{const h=signedAppend();refused(await send("POST",c.circle+"/messages?atHead=0",[...h,h.find(([n])=>n===name)],Buffer.from("x")),status,code);});
 }
 for(const [name,value] of [["Cookie","a=b"],["Range","bytes=0-1"],["If-None-Match","\"x\""],["Authorization","Bearer x"],["Content-Encoding","gzip"]]){
  await check("field "+name,async()=>refused(await send("GET",head,[...fresh(),[name,value]]),400,"invalid_request"));
 }
 let n=0;
 await check("one winner per slot",async()=>{
  const race=await Promise.all([alice,bob,carol].map(m=>append(c,m,0,Buffer.from(m.memberID))));
  assert.deepEqual(race.map(r=>r.status).sort(),[201,409,409]);n=1;
 });
 const big=Buffer.alloc(65536,0xff);
 await check("64 KiB payload and exact retry",async()=>{
  const id=newMessageID(now()),r=await append(c,bob,n,big,id);assert.equal(r.status,201,r.text);
  assert.equal((await append(c,bob,n,big,id)).status,200);n++;
  const page=await call(carol,"GET",c.circle+"/messages?after=1");
  assert.equal(page.body.messages[0].payload,big.toString("base64url"));
 });
 await check("chunked body",async()=>{const r=await append(c,bob,n,Buffer.from("chunked"),undefined,{framing:"chunked"});if(r.status===201)n++;assert.equal(r.status,201,r.text);});
 await check("payload over the limit",async()=>refused(await append(c,bob,n,Buffer.alloc(65537)),413,"payload_too_large"));
 await check("20 appends in a row",async()=>{
  const from=times.length;
  for(let i=0;i<20;i++,n++){const r=await append(c,c.members[i%3],n,Buffer.from("m"+i));assert.equal(r.status,201,r.text);}
  const t=times.slice(from).sort((a,b)=>a-b);return "median "+Math.round(t[10])+" ms, slowest "+Math.round(t[19])+" ms (from this client)";
 });
 await check("eight Circles at once",async()=>{const all=await Promise.all(Array.from({length:8},()=>open(2)));assert.equal(new Set(all.map(x=>x.circle)).size,8);});
 await check("Push is refused after the proof",async()=>refused(await call(alice,"DELETE",c.circle+"/push-subscriptions/"+newID()),501,"feature_unavailable"));
 await check("leave closes",async()=>{
  const d=await open(2);assert.equal((await call(d.members[0],"POST",d.circle+"/leave")).body.state,"closed");
  refused(await append(d,d.members[1],0,Buffer.from("late")),410,"circle_closed");
 });
 await check("setup needs the operator key",async()=>{assert.equal((await send("POST","/setup",[["Content-Type","application/x-www-form-urlencoded"]],Buffer.from("action=setup"))).status,403);});
 if(state){
  const d=await open(2),messages=[];
  for(let i=0;i<5;i++){const p=Buffer.from("kept "+i);assert.equal((await append(d,d.members[i%2],i,p)).status,201);messages.push([String(i+1),p.toString("base64url")]);}
  const target=d.circle+"/head",headers=signedHeaders(origin,d.members[0],{method:"GET",target,created:now(),expires:now()+300});
  assert.equal((await send("GET",target,headers)).status,200);
  writeFileSync(state,JSON.stringify({circle:d.circle,messages,replay:{target,headers},
   members:d.members.map(({privateKey,...m})=>({...m,pkcs8:privateKey.export({format:"der",type:"pkcs8"}).toString("base64")}))}),{mode:0o600});
 }
}
const t=[...times].sort((a,b)=>a-b);
console.log(JSON.stringify({kind:"CIRCLEPOST_TRIAL",origin,passed,failed,requests:t.length,medianMs:Math.round(t[t.length>>1]),conformance:"NOT_RUN"}));
process.exitCode=failed?1:0;
