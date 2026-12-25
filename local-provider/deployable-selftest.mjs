// Self-test of the deployable Worker (src/worker.mjs, wrangler.toml) in workerd over
// HTTPS on the loopback interface: closed before the setup, the setup, access codes,
// a restart, and the cleanup by alarm. Nothing is deployed. No conformance claim.
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {request} from "node:https";
import {randomBytes} from "node:crypto";
import {mkdirSync,mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {newFormation,newMember,newMessageID,signedHeaders} from "./signed-client.mjs";
import {wallet} from "./token-client.mjs";
import {startDeployable} from "./workerd/deployable.mjs";

const work=mkdtempSync(join(tmpdir(),"circlepost-deployable-"));
const folder=name=>{const d=join(work,name);mkdirSync(d);return d;};
const key=randomBytes(32).toString("hex"),now=()=>Math.floor(Date.now()/1000);
let requests=0,running=null;
function send(server,method,target,{headers=[],body,host}={}){
 requests++;
 const at=new URL(server.address);
 return new Promise((done,fail)=>{
  const sized=body!==undefined||method!=="GET"?["Content-Length",String(Buffer.byteLength(body??""))]:[];
  const req=request({host:"localhost",port:at.port,ca:server.ca,agent:false,method,path:target,setHost:false,headers:["Host",host??at.host,...sized,...headers.flat()]},res=>{
   const chunks=[];res.on("data",c=>chunks.push(c));
   res.on("end",()=>{const text=Buffer.concat(chunks).toString("utf8");let value={};try{value=JSON.parse(text);}catch{}
    done({status:res.statusCode,headers:res.headers,text,body:value,code:value.code?.replace("circlepost.","")});});
  });
  req.on("error",fail);req.end(body);
 });
}
const operate=(server,action,{key:k=key,host,html=false,...fields}={})=>send(server,"POST","/setup",{host,
 headers:[["Content-Type","application/x-www-form-urlencoded"],...(html?[]:[["Accept","application/json"]])],body:new URLSearchParams({key:k,action,...fields}).toString()});
const signed=(server,origin,m,method,target,{body,messageID,extra=[]}={})=>
 send(server,method,target,{body,headers:[...signedHeaders(origin,m,{method,target,body,messageID,created:now()}),...extra]});
async function provision(server,origin,token){
 const members=[newMember(),newMember()],f=newFormation(origin,members,now()),path="/v1/formations/"+f.formationID;
 const r=await signed(server,origin,members[0],"PUT",path,{body:f.body,extra:token?[["CirclePost-Admission-Token",token]]:[]});
 return {r,members,f,path,circle:"/v1/circles/"+r.body.circleID};
}
async function activate(server,origin,c){let r;for(const m of c.members)r=await signed(server,origin,m,"POST",c.path+"/activation",{body:c.f.confirmation});assert.equal(r.body.state,"active",r.text);}
const start=async(...a)=>running=await startDeployable(...a);
const stop=async()=>{await running?.stop();running=null;};
const run=(args,env={})=>new Promise(done=>{const p=spawn(process.execPath,args,{env:{...process.env,...env},stdio:["ignore","pipe","inherit"]});let out="";p.stdout.on("data",d=>out+=d);p.once("exit",status=>done({status,out}));});

try{
 // Without a usable key nothing opens, whatever a request says.
 for(const vars of [{},{OPERATOR_KEY:"change-me"}]){
  const s=await start({dir:folder("closed"+Object.keys(vars).length),vars});
  assert.equal((await send(s,"GET","/setup")).status,503);
  assert.equal((await operate(s,"setup",{key:vars.OPERATOR_KEY??"undefined"})).status,503);
  assert.deepEqual([(await send(s,"GET","/v1/capabilities")).status],[503]);
  await stop();
 }

 // The default configuration, with access codes.
 const dir=folder("codes");
 let s=await start({dir,vars:{OPERATOR_KEY:key}});
 const origin=s.address,port=s.port;
 for(const target of ["/v1/capabilities","/v1/circles/"+"A".repeat(22)+"/head"]){
  const r=await send(s,"GET",target);assert.deepEqual([r.status,r.code],[503,"delivery_service_unavailable"]);
 }
 assert.deepEqual([(await send(s,"GET","/")).status,(await send(s,"GET","/")).headers.location],[302,origin+"/setup"]);
 const first=await send(s,"GET","/setup");
 assert.equal(first.status,200);assert.ok(first.text.includes(origin));assert.match(first.headers["content-security-policy"],/default-src 'none'/);
 assert.equal((await operate(s,"setup",{key:key.slice(1)+"x"})).status,403);
 assert.equal((await operate(s,"setup",{key:""})).status,403);
 assert.equal((await operate(s,"show")).status,409);
 assert.equal((await send(s,"POST","/setup",{headers:[["Content-Type","application/json"]],body:JSON.stringify({key,action:"setup"})})).status,400);
 assert.equal((await send(s,"POST","/setup",{headers:[["Content-Type","application/x-www-form-urlencoded"]],body:"x".repeat(5000)})).status,400);
 assert.equal((await send(s,"GET","/v1/capabilities")).status,503,"still closed");
 // Two clicks at once: one of them sets it up.
 const both=await Promise.all([operate(s,"setup"),operate(s,"setup")]);
 assert.deepEqual(both.map(r=>r.status===200).sort(),[false,true],both.map(r=>r.text).join());
 const setup=both.find(r=>r.status===200);
 assert.equal(setup.body.origin,origin);assert.match(setup.body.accessCode,/^[A-Za-z0-9_-]{43}$/);
 assert.equal((await operate(s,"setup")).status,409,"only once");
 const discovery=(await send(s,"GET","/v1/capabilities")).body;
 assert.deepEqual(discovery.supportedOptionalFeatures,["client-admission"]);
 assert.equal(discovery.clientAdmission.issuerKeys.length,1);
 // The address is fixed: the same Worker under another name serves nothing.
 assert.equal((await send(s,"GET","/v1/capabilities",{host:"127.0.0.1:"+port})).status,400);

 const {blindOne,finalize}=wallet(new URL(origin).host,discovery.clientAdmission.issuerKeys[0]);
 async function tokens(code,count){
  const pending=Array.from({length:count},blindOne);
  const body=JSON.stringify({attester:"enrollment-token",blindedMessages:pending.map(p=>p.blinded.toString("base64url")),evidence:{token:code},issuedAt:now(),
   tokenKeyID:discovery.clientAdmission.issuerKeys[0].tokenKeyID});
  const r=await send(s,"POST","/v1/admission/tokens",{headers:[["Content-Type","application/json"]],body});
  return r.status===200?r.body.blindSignatures.map((x,i)=>finalize(pending[i],x)):[r.status,r.code];
 }
 const [t1,t2]=await tokens(setup.body.accessCode,2);
 assert.deepEqual(await tokens(randomBytes(32).toString("base64url"),1),[403,"admission_rejected"]);
 assert.deepEqual(await provision(s,origin).then(({r})=>[r.status,r.code]),[403,"admission_required"]);
 const c=await provision(s,origin,t1);assert.equal(c.r.status,201,c.r.text);
 assert.deepEqual(await provision(s,origin,t1).then(({r})=>[r.status,r.code]),[403,"admission_required"]);
 await activate(s,origin,c);
 assert.equal((await signed(s,origin,c.members[0],"POST",c.circle+"/messages?atHead=0",{body:Buffer.from("one"),messageID:newMessageID(now())})).status,201);
 // A second code; blocking the first one counts at once.
 const second=(await operate(s,"add")).body.accessCode;
 assert.equal((await tokens(second,1)).length,1);
 assert.equal((await operate(s,"block",{code:"00000000"})).status,404);
 assert.equal((await operate(s,"block",{code:setup.body.accessCode})).status,200);
 assert.deepEqual(await tokens(setup.body.accessCode,1),[403,"admission_rejected"]);
 const shown=(await operate(s,"show")).body;
 assert.deepEqual(shown.codes.map(x=>x.revoked),[true,false]);
 const html=await operate(s,"show",{html:true});
 assert.match(html.text,/blocked/);assert.ok(!html.text.includes(second)&&!html.text.includes(key),"no secret on the page");
 // A new process over the same files, as after a deployment.
 await stop();s=await start({dir,port,vars:{OPERATOR_KEY:key}});
 const page=await signed(s,origin,c.members[1],"GET",c.circle+"/messages?after=0");
 assert.equal(Buffer.from(page.body.messages[0].payload,"base64url").toString(),"one");
 assert.deepEqual(await provision(s,origin,t1).then(({r})=>r.status),403,"spent before the restart");
 assert.equal((await provision(s,origin,t2)).r.status,201);
 assert.equal((await operate(s,"setup")).status,409);
 await stop();

 // Without access codes, and the check that also runs against a real deployment.
 const open=folder("open"),state=join(work,"trial.json"),env={NODE_EXTRA_CA_CERTS:join(open,"cert.pem")};
 s=await start({dir:open,vars:{OPERATOR_KEY:key,CLIENT_ADMISSION:"none"}});
 assert.deepEqual((await operate(s,"setup")).body,{origin:s.address,accessCode:null});
 assert.equal((await operate(s,"add")).status,409);
 const check=[fileURLToPath(new URL("../trial/check.mjs",import.meta.url)),"--origin",s.address,"--state",state],again=s.port;
 let r=await run(check,env);assert.equal(r.status,0,r.out);
 await stop();s=await start({dir:open,port:again,vars:{OPERATOR_KEY:key,CLIENT_ADMISSION:"none"}});
 r=await run(check,env);assert.equal(r.status,0,r.out);assert.match(r.out,/survived/);
 await stop();
 console.log(JSON.stringify({kind:"CIRCLEPOST_DEPLOYABLE_SELFTEST",requests,conformance:"NOT_RUN",deployment:"NONE"}));
}finally{await stop();rmSync(work,{recursive:true,force:true});}
