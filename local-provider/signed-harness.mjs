// Shared set-up of the signed self-tests: starts server.mjs as its own process
// in the runtime of CIRCLEPOST_LOCAL_RUNTIME (node by default) and talks to it
// over real loopback HTTP with the independent signer of signed-client.mjs.
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {request as httpRequest} from "node:http";
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createInterface} from "node:readline";
import {fileURLToPath} from "node:url";
import {newFormation,newMember,signedHeaders} from "./signed-client.mjs";

export const runtime=process.env.CIRCLEPOST_LOCAL_RUNTIME??"node",origin="https://delivery.example:8443";
export const refused=(r,status,code)=>assert.deepEqual([r.status,r.code],[status,code]);

/** `limits` replaces values of the capabilities fixture. */
export async function startProvider({limits={}}={}){
 const dir=mkdtempSync(join(tmpdir(),"circlepost-signed-selftest-"));
 const capabilities=JSON.parse(readFileSync(new URL("../vendor/circlepost-spec/capabilities-core.json",import.meta.url)));
 Object.assign(capabilities.limits,limits);
 const file=join(dir,"capabilities.json");writeFileSync(file,JSON.stringify(capabilities));
 const server=spawn(process.execPath,["--no-warnings",fileURLToPath(new URL("./server.mjs",import.meta.url)),
  "--origin",origin,"--dir",join(dir,"data"),"--capabilities",file,"--port","0","--control-port","0"],{stdio:["ignore","pipe","inherit"]});
 let logged=0,sent=0,offset=0;
 const started=await new Promise((done,fail)=>{
  server.once("exit",status=>fail(Error("server stopped with status "+status)));
  createInterface({input:server.stdout}).on("line",line=>{
   const entry=JSON.parse(line);
   if(entry.kind==="request")logged++;
   if(entry.kind==="circlepost-s04-local-provider")done(entry);
  });
 });
 assert.equal(started.runtime,runtime);
 const port=Number(new URL(started.listen).port);
 const now=()=>Math.floor(Date.now()/1000)+offset;

 // node:http sends header pairs as given, including repeated names.
 function send(method,target,headers=[],body){
  sent++;
  return new Promise((done,fail)=>{
   const req=httpRequest({host:"127.0.0.1",port,method,path:target,setHost:false,agent:false,
    headers:["Host","127.0.0.1:"+port,...(body||method!=="GET"?["Content-Length",String(body?.length??0)]:[]),...headers.flat()]},res=>{
    const chunks=[];
    res.on("data",c=>chunks.push(c));
    res.on("end",()=>{
     assert.equal(res.headers["cache-control"],"no-store",method+" "+target);
     const value=JSON.parse(Buffer.concat(chunks).toString("utf8"));
     done({status:res.statusCode,headers:res.headers,body:value,code:value.code?.replace("circlepost.","")});
    });
   });
   req.on("error",fail);
   req.end(body);
  });
 }
 const call=(member,method,target,{body,messageID,...signature}={})=>
  send(method,target,signedHeaders(origin,member,{method,target,body,messageID,created:now(),...signature}),body);
 async function control(path,body){
  const r=await fetch(started.control+path,{method:"POST",body:body&&JSON.stringify(body)});
  assert.equal(r.status,200);
  return r.json();
 }
 async function advance(seconds){offset=(await control("/clock",{advanceSeconds:seconds})).offset;}
 async function form(count){
  const members=Array.from({length:count},newMember),formation=newFormation(origin,members,now()),path="/v1/formations/"+formation.formationID;
  const provisioned=await call(members[0],"PUT",path,{body:formation.body});
  assert.equal(provisioned.status,201,JSON.stringify(provisioned.body));
  assert.equal(provisioned.body.state,"pending");
  return {members,formation,path,circle:"/v1/circles/"+provisioned.body.circleID,circleID:provisioned.body.circleID};
 }
 async function activate({members,formation,path}){
  let last;
  for(const m of members)last=await call(m,"POST",path+"/activation",{body:formation.confirmation});
  assert.equal(last.body.state,"active",JSON.stringify(last.body));
 }
 /** Every request was answered with exactly one log line; `extra` were sent elsewhere. */
 async function allLogged(extra=0){
  for(let i=0;i<50&&logged<sent+extra;i++)await new Promise(r=>setTimeout(r,20));
  assert.equal(logged,sent+extra,"one log line per request");
  return logged;
 }
 async function stop(){
  const stopped=new Promise(done=>server.once("exit",done));
  server.kill("SIGTERM");await stopped;
  rmSync(dir,{recursive:true,force:true});
 }
 return {limits:capabilities.limits,port,now,send,call,control,advance,form,activate,allLogged,stop};
}
