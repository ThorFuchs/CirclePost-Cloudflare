// The boundary values that all CirclePost implementations share
// (vendor/circlepost-spec/wire-boundaries.json, CP-E09), against the real
// parsers and the real store, in the runtime of CIRCLEPOST_LOCAL_RUNTIME.
// Requests are signed by the independent signer of signed-client.mjs and enter
// at the store's request entry, not over HTTP. Synthetic payloads, no MLS; no
// conformance claim.
import assert from "node:assert/strict";
import {generateKeyPairSync} from "node:crypto";
import {readFileSync} from "node:fs";
import {LAST_SECOND,SHORTEST,runtime,startStore} from "./boundary-harness.mjs";
import {newFormation,newID,newMember,newMessageID} from "./signed-client.mjs";

const origin="https://delivery.example:8443";
const fixture=JSON.parse(readFileSync(new URL("../vendor/circlepost-spec/wire-boundaries.json",import.meta.url),"utf8"));
const NOW=1796200000,LAST_SEQUENCE=18446744073709551614n;

const {run,stop,sql,provision,active}=await startStore(origin);
const code=r=>r.body.code?.replace("circlepost.","");
const row=(c,sequence)=>["INSERT INTO messages(sequence,sender_member_id,message_id,payload,payload_sha256,stored_at) VALUES (?,?,?,x'01','',?)",
 sequence,c.members[0].memberID,newMessageID(c.at),c.at];
const setHead=v=>["UPDATE circle_meta SET head_sequence=? WHERE singleton=1",v],setFloor=v=>["UPDATE circle_meta SET retention_floor=? WHERE singleton=1",v];
/** Stores the rows `floor` to `head` and starts a new execution. */
async function store(c,head,floor=String(BigInt(head)+1n)){
 const rows=[];for(let n=BigInt(floor);n<=BigInt(head);n++)rows.push(row(c,String(n)));
 await sql(...rows,setHead(head),setFloor(floor));
 assert.ok((await run({op:"open"})).opened);
}
/** The number that a careless parser would read, so that nothing but the spelling is wrong. */
function careless(text){
 const ascii=text.normalize("NFKC").replace(/[\u0660-\u0669]/g,d=>String(d.charCodeAt(0)-0x660)).trim();
 if(/^(0x\d+|\d+\.\d+|\de\d)$/.test(ascii))return BigInt(Number(ascii));
 return BigInt(ascii.replace(/\D/g,"")||"0");
}
/**
 * Whether the service reads `text` from storage. `tested` writes it, and the
 * other statements make the rest of the stored state fit its number.
 */
async function reads(text,tested,companions,request,value){
 if((await run({op:"sql",statements:[tested]})).error)return false; // refused by the schema
 await sql(...companions);
 if(!(await run({op:"open"})).opened)return false;
 const r=await request();
 if(r.status!==200){assert.equal(r.status,503);return false;}
 assert.equal(value(r.body),text);
 return true;
}
/** Runs a request that must be refused without a change of the stored log. */
async function unchanged(request){
 const state=()=>sql(["SELECT head_sequence,retention_floor,circle_state,(SELECT count(*) FROM messages) AS messages,"+
  "(SELECT count(*) FROM authorization_key_rotations) AS rotations,(SELECT count(*) FROM leave_receipts) AS receipts FROM circle_meta"]);
 const before=await state(),r=await request();
 assert.deepEqual(await state(),before);
 return r;
}
const rotationBody=()=>JSON.stringify({algorithm:"ed25519",
 publicKey:generateKeyPairSync("ed25519").publicKey.export({format:"der",type:"spki"}).subarray(-32).toString("base64url")});
/** A provision body with another spelling of issuedAt. */
const issuedAt=token=>{
 const body=newFormation(origin,[newMember(),newMember()],NOW).body.toString();
 assert.ok(body.includes('"issuedAt":'+NOW));
 return run({op:"provision-shape",text:body.replace('"issuedAt":'+NOW,'"issuedAt":'+token)});
};

const storedNotRun=[];
const groups={
 async decimalStrings({text,...expected}){
  const n=careless(text),c=await active(NOW);
  const cursor=await c.fetch(NOW,text);
  assert.ok(cursor.status===200||["cursor_ahead","invalid_request"].includes(code(cursor)),JSON.stringify(cursor));
  assert.equal(code(cursor)!=="invalid_request",expected.cursor,"cursor");

  // As atHead, at a Circle whose head has that number.
  const near=n>LAST_SEQUENCE?LAST_SEQUENCE:n;
  await store(c,String(near));
  const append=await c.append(NOW,text);
  assert.deepEqual([append.status,code(append)],
   !expected.head?[400,"invalid_request"]:n===LAST_SEQUENCE?[503,"delivery_service_unavailable"]:[201,undefined],"atHead");

  // node:sqlite cuts a stored text at a NUL when it reads it, so only workerd
  // can show how the service treats this one. The service never writes it.
  if(runtime==="node"&&text.includes("\0")){storedNotRun.push(text);return;}
  const h=await active(NOW);
  assert.equal(await reads(text,setHead(text),[setFloor(String(n+1n))],()=>h.head(NOW),b=>b.head),expected.head,"head");
  const f=await active(NOW);
  assert.equal(await reads(text,setFloor(text),[setHead(String(n>0n?n-1n:0n))],()=>f.head(NOW),b=>b.retentionFloor),expected.floor,"floor");
  const s=await active(NOW);
  assert.equal(await reads(text,row(s,text),[setHead(String(n)),setFloor(String(n>0n?n:1n))],
   ()=>s.fetch(NOW,String(n>0n?n-1n:0n)),b=>b.messages[0]?.sequence),expected.sequence,"sequence");
 },
 async jsonIntegers({token,integer,utcSecond}){
  assert.deepEqual(await run({op:"json",text:'{"n":'+token+"}"}),integer?{value:{n:Number(token)}}:{refused:true});
  assert.equal((await issuedAt(token)).valid,utcSecond);
 },
 // The service writes such strings and never reads one: every time in a
 // request is an integer. A string in its place is refused.
 async utcStrings({text,second}){
  assert.equal((await issuedAt(JSON.stringify(text))).valid,false);
  if(second===null)return;
  if(second+SHORTEST<=LAST_SECOND){
   const c=await active(second),r=await c.append(second,"0");
   assert.deepEqual([r.status,r.body.storedAt],[201,text]);
   assert.equal((await c.fetch(second,"0")).body.messages[0].storedAt,text);
  }else{
   const c=await active(second-3600),r=await c.rotate(second-3600,c.members[0],newID(),rotationBody());
   assert.deepEqual([r.status,r.body.expiresAt],[201,text]);
  }
 },
 async fetchLimits({text,rows}){
  const c=await active(NOW);await store(c,"101","1");
  const r=await c.fetch(NOW,"0",text);
  if(rows===null)assert.deepEqual([r.status,code(r)],[400,"invalid_request"]);
  else assert.deepEqual([r.status,r.body.messages.length,r.body.nextCursor,r.body.hasMore],[200,rows,String(rows),true]);
 },
 async fetchCursors({after,retentionFloor,head,status,code:problem,firstSequence}){
  const c=await active(NOW);await store(c,head,retentionFloor);
  const r=await c.fetch(NOW,after);
  assert.deepEqual([r.status,r.body.code??null],[status,problem]);
  if(status===200)assert.deepEqual([r.body.messages[0]?.sequence??null,r.body.nextCursor,r.body.headAtRead],[firstSequence,head,head]);
  if(status===410)assert.deepEqual([r.body.requestedCursor,r.body.retentionFloor,r.body.head],[after,retentionFloor,head]);
 },
 async appendPositions({head,atHead,now,retentionSeconds,status,code:problem,sequence}){
  const c=await active(now,retentionSeconds);await store(c,head);
  const send=()=>c.append(now,atHead),r=await (status===201?send():unchanged(send));
  assert.deepEqual([r.status,r.body.code??null,r.body.sequence??null],[status,problem,sequence]);
 },
 async messageIDs({messageID,now,status,code:problem}){
  const c=await active(now),send=()=>c.append(now,"0",messageID),r=await (status===201?send():unchanged(send));
  assert.deepEqual([r.status,r.body.code??null],[status,problem]);
 },
 async signatureTimes({created,expires,now,valid}){
  const c=await active(now),r=await c.head(now,{created,expires});
  assert.deepEqual([r.status,code(r)],valid?[200,undefined]:[401,"signature_expired"]);
 },
 async deadlines({kind,start,seconds,deadline}){
  const refused=r=>assert.deepEqual([r.status,code(r)],[503,"delivery_service_unavailable"]);
  if(kind==="formation"){
   assert.equal(seconds,86400);
   const {result}=await provision(start,SHORTEST);
   if(deadline!==null)return assert.deepEqual([result.status,result.expiresAt],[201,deadline]);
   assert.deepEqual([result.status,result.code],[503,"circlepost.delivery_service_unavailable"]);
   assert.deepEqual(await sql(["SELECT name FROM sqlite_master WHERE name='circle_meta'"]),[[]],"nothing was created");
  }else if(kind==="retention"){
   // Both operations that start a retention period: Append and the closing Leave.
   const c=await active(start,seconds),append=()=>c.append(start,"0"),leave=()=>c.leave(start,c.members[0]);
   if(deadline===null){refused(await unchanged(append));refused(await unchanged(leave));return;}
   assert.equal((await append()).status,201);
   const closed=await leave();
   assert.deepEqual([closed.status,closed.body.closedAt+seconds],[200,deadline]);
  }else if(kind==="rotation"){
   assert.equal(seconds,3600);
   const c=await active(start),rotate=()=>c.rotate(start,c.members[0],newID(),rotationBody());
   if(deadline===null)return refused(await unchanged(rotate));
   const r=await rotate();
   assert.deepEqual([r.status,Date.parse(r.body.expiresAt)/1000],[201,deadline]);
  }else{
   assert.deepEqual([kind,seconds],["leave-receipt",86400]);
   // The closing Leave needs a whole retention period and comes earlier.
   const closing=LAST_SECOND-SHORTEST,c=await active(closing);
   assert.equal((await c.leave(closing,c.members[0])).status,200);
   const leave=()=>c.leave(start,c.members[1]);
   if(deadline===null)return refused(await unchanged(leave));
   const r=await leave();
   assert.deepEqual([r.status,r.body.receiptExpiresAt],[200,deadline]);
  }
 },
 async retentionExpiry({storedAt,retentionSeconds,now,retained}){
  const c=await active(storedAt,retentionSeconds);
  assert.equal((await c.append(storedAt,"0")).status,201);
  if(now<LAST_SECOND){
   const r=await c.fetch(now,"0");
   return assert.deepEqual([r.status,r.body.messages?.length??code(r)],retained?[200,1]:[410,"cursor_expired"]);
  }
  // No signature can be valid in the very last second, because it would have to
  // expire later. Retirement of the closed Circle needs no request.
  assert.equal((await c.leave(storedAt,c.members[0])).status,200);
  assert.equal((await run({op:"retire",now:now-1})).reason,"ordinary-access");
  const r=await run({op:"retire",now});
  assert.equal(r.kind==="retirement-sealed",!retained,JSON.stringify(r));
 }
};

try{
 const cases={},failures=[];
 assert.deepEqual(Object.keys(fixture).filter(k=>Array.isArray(fixture[k])&&k!=="sources"),Object.keys(groups),"every group of the fixture is known");
 for(const [group,check] of Object.entries(groups)){
  cases[group]=fixture[group].length;
  for(const entry of fixture[group])try{await check(entry);}catch(error){failures.push(group+"/"+entry.id+": "+error.message);}
 }
 assert.deepEqual(failures,[]);
 assert.deepEqual(storedNotRun,runtime==="node"?["1\0"]:[]);
 console.log(JSON.stringify({kind:"CP_BOUNDARIES_LOCAL_SELFTEST",runtime,node:process.version,total:Object.values(cases).reduce((a,b)=>a+b),cases,storedNotRun,conformance:"NOT_RUN"}));
}finally{await stop();}
