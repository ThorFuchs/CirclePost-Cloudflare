// Signed self-test of the resource limits (CP-RL-001) over real loopback HTTP,
// for both runtimes. The limits are smaller than in the fixture, so that each
// one is reached with a few requests. Synthetic payloads, no MLS; no
// conformance claim.
import assert from "node:assert/strict";
import {newMember,newMessageID} from "./signed-client.mjs";
import {refused,runtime,startProvider} from "./signed-harness.mjs";

const DAY=86400,PAYLOAD=65536;
const p=await startProvider({limits:{maxRetainedMessages:6,maxRetainedPayloadBytes:2*PAYLOAD+9000,newAppendsPerMemberPerDay:4}});
const {limits,now,call,control,advance,form,activate}=p,retention=limits.minimumRetentionSeconds;
let requests=0;
const send=(c,m,at,payload,messageID=newMessageID(now()))=>call(m,"POST",c.circle+"/messages?atHead="+at,{body:Buffer.from(payload),messageID});
const retryAfter=r=>Number(r.headers["retry-after"]);
// The provider's clock keeps running between two requests.
const near=(actual,expected)=>assert.ok(actual<=expected+1&&actual>=expected-10,actual+" is about "+expected);
async function open(count){const c=await form(count);await activate(c);return c;}
async function append(c,m,at,payload,messageID){
 const r=await send(c,m,at,payload,messageID);
 assert.deepEqual([r.status,r.body.sequence],[201,String(at+1)],JSON.stringify(r.body));
}
const nextDay=()=>DAY-now()%DAY;

try{
 // Daily budget: per member, exact retries are free, reset at the next UTC day.
 await advance(nextDay());
 {
  const c=await open(2),[alice,bob]=c.members,last=newMessageID(now());
  for(let i=0;i<3;i++)await append(c,alice,i,"a"+i);
  await append(c,alice,3,"a3",last);
  const over=await send(c,alice,4,"a4");
  refused(over,429,"rate_limited");near(retryAfter(over),nextDay());
  assert.equal((await send(c,alice,3,"a3",last)).status,200,"an exact retry costs nothing");
  await append(c,bob,4,"b0");
  await control("/restart");
  refused(await send(c,alice,5,"a4"),429,"rate_limited");
  await advance(nextDay());
  await append(c,alice,5,"a4");
 }

 // Message count: no early eviction; the oldest message's expiry makes room.
 {
  const c=await open(2),[alice,bob]=c.members;
  await append(c,alice,0,"first");
  const expiry=now()+retention;
  await advance(3600);
  for(let i=1;i<4;i++)await append(c,alice,i,"m"+i);
  for(let i=4;i<6;i++)await append(c,bob,i,"m"+i);
  const full=await send(c,bob,6,"m6");
  refused(full,429,"circle_capacity");near(retryAfter(full),expiry-now());
  const both=await send(c,alice,6,"m6");
  refused(both,429,"circle_capacity");near(retryAfter(both),expiry-now());
  await control("/restart");
  refused(await send(c,bob,6,"m6"),429,"circle_capacity");
  assert.equal((await call(bob,"GET",c.circle+"/messages?after=0")).body.messages.length,6,"nothing was evicted");
  await advance(expiry-now()-30);
  refused(await send(c,bob,6,"m6"),429,"circle_capacity");
  await advance(40);
  await append(c,bob,6,"m6");
  const gap=await call(bob,"GET",c.circle+"/messages?after=0");
  refused(gap,410,"cursor_expired");
  assert.deepEqual([gap.body.retentionFloor,gap.body.head],["2","7"]);
  refused(await send(c,bob,7,"m7"),429,"circle_capacity");
  assert.equal((await call(alice,"POST",c.circle+"/leave")).body.state,"closed","a full Circle can be left");
 }

 // Payload bytes: exact to the byte.
 {
  const c=await open(2),[alice,bob]=c.members;
  await append(c,alice,0,Buffer.alloc(PAYLOAD,1));
  await append(c,alice,1,Buffer.alloc(PAYLOAD,2));
  refused(await send(c,bob,2,Buffer.alloc(9001,3)),429,"circle_capacity");
  await append(c,bob,2,Buffer.alloc(9000,3));
  refused(await send(c,bob,3,"x"),429,"circle_capacity");
 }

 // Key budget: 64 keys for the lifetime of a membership, the first included.
 {
  const c=await open(2),[alice]=c.members;let current=alice;
  const target=key=>c.circle+"/members/"+alice.memberID+"/authorization-key-rotations/"+key.keyID;
  const register=key=>call(current,"PUT",target(key),{body:Buffer.from(JSON.stringify({algorithm:"ed25519",publicKey:key.publicKey}))});
  const fresh=()=>({...newMember(),memberID:alice.memberID});
  for(let used=1;used<limits.maxLifetimeKeysPerMember;used++){
   if(used%5===0)await advance(60); // control budget
   const key=fresh();
   assert.equal((await register(key)).status,201,"key "+(used+1));
   assert.equal((await call(key,"POST",target(key)+"/confirm")).body.state,"confirmed");
   current=key;
  }
  await advance(60);
  refused(await register(fresh()),409,"key_budget_exhausted");
  await control("/restart");
  refused(await register(fresh()),409,"key_budget_exhausted");
  assert.equal((await call(current,"GET",c.circle+"/head")).status,200,"the last key stays active");
 }
 requests+=await p.allLogged();
}finally{await p.stop();}

// Expired rows are removed in batches of 128. A larger backlog must not turn
// into refusals: it is normal for a busy Circle that was quiet for a while.
const q=await startProvider();
try{
 await q.advance(60-q.now()%60);
 const c=await q.form(8);await q.activate(c);
 const head=m=>q.call(m,"GET",c.circle+"/head");
 const statuses=async()=>{const out=[];for(let i=0;i<4;i++)out.push((await head(c.members[i])).status);return out;};
 for(let i=0;i<300;i++)assert.equal((await q.call(c.members[i%8],"POST",c.circle+"/messages?atHead="+i,{body:Buffer.from("m"+i),messageID:newMessageID(q.now())})).status,201);
 await q.advance(400);
 assert.deepEqual(await statuses(),[200,200,200,200],"300 expired nonces");
 await q.advance(q.limits.minimumRetentionSeconds);
 assert.deepEqual(await statuses(),[200,200,200,200],"300 expired messages");
 const r=(await head(c.members[4])).body;
 assert.deepEqual([r.head,r.retentionFloor],["300","301"]);
 requests+=await q.allLogged();
}finally{await q.stop();}
console.log(JSON.stringify({kind:"LOCAL_PROVIDER_LIMITS_SELFTEST",runtime,node:process.version,requests,conformance:"NOT_RUN",deployment:"NONE"}));
