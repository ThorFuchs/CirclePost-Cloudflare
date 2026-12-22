// Signed self-test of the local Delivery Service over real loopback HTTP, for
// both runtimes: node (default) and CIRCLEPOST_LOCAL_RUNTIME=workerd.
// Synthetic payloads, no MLS; no conformance claim.
import assert from "node:assert/strict";
import {connect} from "node:net";
import {newFormation,newID,newMember,newMessageID,signedHeaders} from "./signed-client.mjs";
import {origin,refused,runtime,startProvider} from "./signed-harness.mjs";

const {limits,port,now,send,call,control,advance,form,activate,allLogged,stop}=await startProvider();
/** The bytes of a request line and headers that no HTTP client would send. */
function rawStatus(target){
 return new Promise((done,fail)=>{
  const socket=connect(port,"127.0.0.1",()=>socket.write("GET "+target+" HTTP/1.1\r\nHost: 127.0.0.1:"+port+"\r\nConnection: close\r\n\r\n","latin1"));
  let data="";
  socket.on("data",d=>data+=d);socket.on("error",fail);socket.on("close",()=>done(Number(data.split(" ")[1])));
 });
}

try{
 // Edges: no answer to an unsigned request depends on stored state.
 assert.equal((await send("GET","/v1/capabilities")).body.protocol,"CirclePost");
 refused(await send("GET","/v1/capabilities",[["Cookie","a=b"]]),400,"invalid_request");
 const c=await form(3),[alice,bob,carol]=c.members;
 for(const id of [c.circleID,newID()]){
  refused(await send("GET","/v1/circles/"+id+"/head"),401,"authentication_required");
  refused(await call(newMember(),"GET","/v1/circles/"+id+"/head"),401,"authentication_failed");
 }
 // Without client admission no request evaluates a token (CP-AP-001 §13).
 {
  const at=now(),members=[newMember(),newMember()],f=newFormation(origin,members,at),target="/v1/formations/"+f.formationID;
  const headers=signedHeaders(origin,members[0],{method:"PUT",target,body:f.body,created:at});
  assert.equal((await send("PUT",target,[...headers,["CirclePost-Admission-Token","x"],["CirclePost-Admission-Token","y"]],f.body)).status,201);
 }
 for(const target of ["/v1/./capabilities","/v1//capabilities","/v1/x/../capabilities","/v1/%63apabilities","/v1/capabilities?"]){
  assert.equal(await rawStatus(target),400,target+" is refused, not repaired");
 }

 // Content-Type: absent or unsupported is 415; repeated, also by a comma, is a
 // generic 400 (CP-AP-001 §13). Neither depends on stored state.
 for(const path of [c.path,"/v1/formations/"+newID()]){
  const activation=types=>send("POST",path+"/activation",types.map(t=>["Content-Type",t]),c.formation.confirmation);
  for(const types of [[],["text/plain"],["application/json; charset=utf-8"]])refused(await activation(types),415,"unsupported_media_type");
  for(const types of [["application/json, application/json"],["application/json,"],["application/json","application/json"]])refused(await activation(types),400,"invalid_request");
 }

 // Formation: a second provision of the same FormationID, then activation.
 refused(await call(newMember(),"PUT",c.path,{body:c.formation.body}),401,"authentication_failed");
 assert.equal((await call(alice,"PUT",c.path,{body:c.formation.body})).status,200,"creator's identical retry");
 await activate(c);

 // Proof: replay, repeated field, altered body, expiry.
 const target=c.circle+"/head",headers=signedHeaders(origin,alice,{method:"GET",target,created:now()});
 assert.equal((await send("GET",target,headers)).body.head,"0");
 refused(await send("GET",target,headers),401,"nonce_replayed");
 const fresh=()=>signedHeaders(origin,alice,{method:"GET",target,created:now()});
 let h=fresh();refused(await send("GET",target,[...h,h[0]]),401,"authentication_failed");
 h=fresh();refused(await send("GET",target,[...h,h.at(-1)]),401,"authentication_failed");
 refused(await call(alice,"GET",target,{created:now()-400}),401,"signature_expired");

 // A repeated proof field, also by a comma, is invalid proof (CP-AP-001 §13).
 // Earlier checks keep precedence (§15 step 1).
 {
  const append=c.circle+"/messages?atHead=0",body=Buffer.from("x");
  const make=()=>signedHeaders(origin,alice,{method:"POST",target:append,body,messageID:newMessageID(now()),created:now()});
  const names=["CirclePost-Member-ID","Signature-Input","Signature","Content-Digest","CirclePost-Message-ID"];
  const twice=(h,name)=>[...h,h.find(([n])=>n===name)],comma=(h,name)=>h.map(([n,v])=>[n,n===name?v+", "+v:v]);
  for(const name of names)for(const repeat of [twice,comma]){
   refused(await send("POST",append,repeat(make(),name),body),401,"authentication_failed");
   const text=repeat(make(),name).map(([n,v])=>[n,n==="Content-Type"?"text/plain":v]);
   refused(await send("POST",append,text,body),415,"unsupported_media_type");
  }
  for(const name of ["Content-Digest","CirclePost-Message-ID"])for(const repeat of [twice,comma]){
   const unproven=repeat(make(),name).filter(([n])=>!names.slice(0,3).includes(n));
   refused(await send("POST",append,unproven,body),401,"authentication_required");
   refused(await send("POST",append,repeat(make(),name),Buffer.alloc(65537)),413,"payload_too_large");
   refused(await send("GET",target,[...fresh(),...repeat(make(),name).filter(([n])=>n===name)]),400,"invalid_request");
  }
  for(const change of [h=>h.filter(([n])=>n!=="CirclePost-Message-ID"),h=>h.map(([n,v])=>[n,n==="CirclePost-Message-ID"?"m1.x":v])]){
   refused(await send("POST",append,change(make()),body),400,"invalid_request");
  }
 }

 // The ordered log: one winner per slot, idempotent retry, binary payloads.
 const append=(m,at,payload,messageID=newMessageID(now()))=>call(m,"POST",c.circle+"/messages?atHead="+at,{body:payload,messageID});
 const race=await Promise.all([alice,bob,carol].map(m=>append(m,0,Buffer.from(m.memberID))));
 assert.equal(race.filter(r=>r.status===201).length,1,JSON.stringify(race.map(r=>[r.status,r.code])));
 const payload=Buffer.alloc(65536,0xff),messageID=newMessageID(now());
 assert.equal((await append(bob,1,payload,messageID)).body.sequence,"2");
 const retry=await append(bob,1,payload,messageID);
 assert.deepEqual([retry.status,retry.body.sequence],[200,"2"]);
 refused(await append(bob,2,Buffer.alloc(65537)),413,"payload_too_large");
 const page=(await call(carol,"GET",c.circle+"/messages?after=1")).body;
 assert.deepEqual(page.messages.map(m=>[m.sequence,m.payload]),[["2",payload.toString("base64url")]]);

 // A log longer than one audit batch survives a restart. 128 rows per cut.
 let head=2;
 while(head<140){
  await advance(60); // next request budget
  for(let i=0;i<45&&head<140;i++,head++){
   const r=await append(c.members[head%3],head,Buffer.from("message "+head));
   assert.equal(r.status,201,JSON.stringify(r.body));
  }
 }
 await advance(60);
 await control("/restart");
 assert.equal((await call(alice,"GET",target)).body.head,"140","first request after a restart is served");
 refused(await send("GET",target,headers),401,"signature_expired");

 // First provisions of different Circles in parallel, isolated from each other.
 const others=await Promise.all([form(2),form(2),form(2)]);
 assert.equal(new Set(others.map(o=>o.circleID)).size,3);
 await activate(others[0]);
 refused(await call(alice,"GET",others[0].circle+"/head"),401,"authentication_failed");

 // Push is not offered (CP-0001 §7.8): 501, but only after every other denial.
 const p=others[1],[dora,emil]=p.members,registration=Buffer.from('{"platform":"apns","token":"00ff","mode":"generic-alert"}');
 const pushTarget=circle=>circle+"/push-subscriptions/"+newID();
 const register=(m,circle,options)=>call(m,"PUT",pushTarget(circle),{body:registration,...options});
 const unregister=(m,circle)=>call(m,"DELETE",pushTarget(circle));
 refused(await register(emil,p.circle),403,"authorization_key_inactive"); // still pending
 await activate(p);
 for(const circle of [p.circle,"/v1/circles/"+newID()]){
  refused(await send("DELETE",pushTarget(circle)),401,"authentication_required");
  refused(await register(newMember(),circle),401,"authentication_failed");
 }
 refused(await register({...dora,privateKey:emil.privateKey},p.circle),401,"authentication_failed");
 refused(await register(dora,p.circle,{created:now()-400}),401,"signature_expired");
 refused(await register(dora,p.circle,{messageID:newMessageID(now())}),415,"unsupported_media_type");
 const once=pushTarget(p.circle),onceHeaders=signedHeaders(origin,dora,{method:"PUT",target:once,body:registration,created:now()});
 refused(await send("PUT",once,onceHeaders,registration),501,"feature_unavailable");
 refused(await send("PUT",once,onceHeaders,registration),401,"nonce_replayed");
 refused(await unregister(emil,p.circle),501,"feature_unavailable");
 // It uses the member's data budget (CP-RL-001 §3), not the control budget.
 const budget=limits.dataRequestsPerMemberPerMinute;
 await advance(60-now()%60);
 for(let i=0;i<budget;i++)refused(await unregister(dora,p.circle),501,"feature_unavailable");
 refused(await unregister(dora,p.circle),429,"rate_limited");
 refused(await call(dora,"GET",p.circle+"/head"),429,"rate_limited");
 assert.equal((await call(emil,"GET",p.circle+"/head")).status,200);
 // Closure comes first for the remaining reader; the departed member learns nothing.
 assert.equal((await call(dora,"POST",p.circle+"/leave")).body.state,"closed");
 refused(await register(emil,p.circle),410,"circle_closed");
 refused(await unregister(emil,p.circle),410,"circle_closed");
 await advance(60);
 refused(await unregister(dora,p.circle),404,"resource_not_found");

 // Leave closes the Circle, also after a restart.
 assert.equal((await call(bob,"POST",c.circle+"/leave")).body.state,"closed");
 await control("/restart");
 const closed=await call(alice,"GET",target);
 assert.deepEqual([closed.body.state,closed.body.head],["closed","140"]);
 assert.equal((await append(alice,140,Buffer.from("late"))).status,410);

 const requests=await allLogged(5);
 console.log(JSON.stringify({kind:"LOCAL_PROVIDER_SIGNED_SELFTEST",runtime,node:process.version,requests,conformance:"NOT_RUN",deployment:"NONE"}));
}finally{await stop();}
