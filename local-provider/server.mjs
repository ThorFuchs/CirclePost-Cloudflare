// Local provider harness. LOCAL TEST HARNESS ONLY — DO NOT DEPLOY.
//
// Serves the candidate components over real HTTP/1.1 on the
// loopback interface so that independent clients (the Circle SDK) can run
// two-endpoint Core/Pull interop against them:
//   - NamespaceAdmission (src/namespace-admission.mjs): first provision,
//     provider-assigned CircleIDs and the FormationID mapping;
//   - DeliveryStore (src/delivery-store.mjs): proof verification and
//     admission, activation/abort, head, append, fetch, leave, rotation;
//   - dispatch and execution ownership (src/dispatch.mjs, src/executions.mjs),
//     the same code the Durable Objects run.
// Storage is Node's built-in SQLite through a Durable Object storage shim,
// not workerd. The listener is plain HTTP on 127.0.0.1; it stands in for a
// TLS edge whose verifier view is the configured external origin (AC-02 as
// amended by CDA-D14). The clock is this host's wall clock, trusted as is (plus a
// forward-only test offset when the loopback control listener is enabled).
// No conformance, qualification or deployment claim follows from a run.
import {createServer} from "node:http";
import {mkdtempSync,mkdirSync,readFileSync,existsSync,realpathSync} from "node:fs";
import {pathToFileURL} from "node:url";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {dispatch,problem,json,unavailable} from "../src/dispatch.mjs";
import {CircleExecution,NamespaceExecution} from "../src/executions.mjs";
import {validateServiceOffer} from "../src/service-offer.mjs";
import {openStorage} from "./node-storage.mjs";
import {loadAdmission,discovery,createIssuer,createTokenVerifier} from "./admission.mjs";

const MAX_BODY=65536+16384;

/** Frozen F1 discovery fixture; the offer is derived from it, never defaulted. */
export function loadCapabilities(file){
 const capabilities=JSON.parse(readFileSync(file,"utf8"));
 if(capabilities.protocol!=="CirclePost"||capabilities.push?.supported!==false)throw Error("unexpected capabilities fixture");
 return capabilities;
}
export function offerFrom(capabilities,origin){
 const l=capabilities.limits;
 return validateServiceOffer({
  origin,retentionSeconds:l.minimumRetentionSeconds,maxRetainedMessages:l.maxRetainedMessages,
  maxRetainedPayloadBytes:l.maxRetainedPayloadBytes,dataRequestsPerMemberPerMinute:l.dataRequestsPerMemberPerMinute,
  controlRequestsPerMemberPerMinute:l.controlRequestsPerMemberPerMinute,newAppendsPerMemberPerDay:l.newAppendsPerMemberPerDay,
  ...capabilities.namespaceCapacity
 });
}

/**
 * Creates the harness. `origin` is the external CirclePost origin the clients pin;
 * `dir` holds one SQLite file per Circle plus the namespace file. `restart()`
 * drops every execution and storage handle and reopens from the files, like a
 * provider process restart; nothing in memory survives it. `admission` (from
 * loadAdmission) enables CP-CA-001 client admission on provision.
 */
export function createProvider({origin,dir,capabilities,clock=()=>Math.floor(Date.now()/1000),admission=null}){
 const offer=offerFrom(capabilities,origin);
 const authority=new URL(origin).host;
 const discovered=admission?{...capabilities,supportedOptionalFeatures:[...capabilities.supportedOptionalFeatures,"client-admission"],
  clientAdmission:discovery(admission)}:capabilities;
 const verifyToken=admission?createTokenVerifier(admission,authority):null;
 mkdirSync(dir,{recursive:true});
 const sample=()=>({now:clock(),trustworthy:true,executionQualified:true});
 const nsFile=join(dir,"namespace.sqlite");
 let circles,nsStorage,ready,namespace,admissionStorage,issue;
 const circle=({circleID,formationID})=>{
  if(!circles.has(circleID)){
   const storage=openStorage(join(dir,"circle-"+circleID+".sqlite"));
   circles.set(circleID,{storage,execution:new CircleExecution(storage,sample,{circleID,formationID,offer})});
  }
  return circles.get(circleID).execution;
 };
 const boot=()=>{
  circles=new Map();
  if(admission){admissionStorage=openStorage(join(dir,"admission.sqlite"));issue=createIssuer(admission,admissionStorage,authority);}
  const fresh=!existsSync(nsFile);
  nsStorage=openStorage(nsFile);
  namespace=new NamespaceExecution(nsStorage,sample,offer,{
   deliver:(target,envelope)=>circle(target).commitReserved(envelope),
   retire:target=>circle(target).retire(),
   admission:admission&&{verifyToken,newCirclesPerHour:admission.newCirclesPerHour}
  });
  ready=fresh?namespace.genesis():Promise.resolve();
  ready.catch(()=>{});
 };
 boot();

 /** Handles one RawIngress (src/http-auth.d.mts) and returns a Response. */
 async function handle(raw){
  if(admission&&raw.method==="POST"&&raw.rawTarget==="/v1/admission/tokens"){
   const body=raw.body?new Uint8Array(await new Response(raw.body).arrayBuffer()):null;
   let result;
   try{result=issue(raw,body,clock());}catch{return unavailable();}
   return result.kind==="issued"?json(200,result.body):problem(result);
  }
  return dispatch(raw,{origin,discovery:discovered,
   namespace:{resolve:async route=>{await ready;return namespace.resolve(route);},provision:envelope=>namespace.provision(envelope)},
   circle:(target,envelope)=>circle(target).handle(envelope)});
 }

 function close(){
  nsStorage.close();
  admissionStorage?.close();
  for(const c of circles.values())c.storage.close();
 }
 function restart(){close();boot();}
 return {handle,close,restart,offer,authority};
}

/** Adapts one Node request to RawIngress, as the TLS edge would. */
async function rawFromNode(req,provider,listenAuthorities){
 const chunks=[];let size=0;
 for await(const chunk of req){
  size+=chunk.length;if(size>MAX_BODY)return null;
  chunks.push(chunk);
 }
 const bytes=Buffer.concat(chunks);
 const headerOccurrences=[];
 for(let i=0;i<req.rawHeaders.length;i+=2){
  let [name,value]=[req.rawHeaders[i],req.rawHeaders[i+1]];
  // The loopback listener stands in for the edge of the external origin.
  if(name.toLowerCase()==="host"&&listenAuthorities.has(value))value=provider.authority;
  headerOccurrences.push([name,value]);
 }
 const hasBody=bytes.length>0||req.headers["content-length"]!==undefined||req.headers["transfer-encoding"]!==undefined;
 return {
  method:req.method,rawTarget:req.url,externalOrigin:provider.offer.origin,
  rawTargetPreserved:true,occurrencesPreserved:true,authorityAgrees:true,framingQualified:true,contentIsExact:true,
  httpVersion:req.httpVersion==="1.1"?"1.1":req.httpVersion,authority:provider.authority,headerOccurrences,
  body:hasBody?new ReadableStream({start(c){if(bytes.length)c.enqueue(new Uint8Array(bytes));c.close();}}):null
 };
}

export function listen(provider,{port=0,host="127.0.0.1",log=()=>{}}={}){
 const listenAuthorities=new Set();
 const server=createServer(async(req,res)=>{
  let response;
  try{
   const raw=await rawFromNode(req,provider,listenAuthorities);
   response=raw?await provider.handle(raw):problem({status:413,code:"circlepost.payload_too_large"});
  }catch{
   response=unavailable();
  }
  const body=Buffer.from(await response.arrayBuffer());
  // Wire-level observation only: method, target, status and problem code.
  let code;
  if(response.headers.get("content-type")==="application/problem+json"){try{code=JSON.parse(body).code;}catch{}}
  log({method:req.method,target:req.url,status:response.status,...(code?{code}:{})});
  const headers={};
  response.headers.forEach((v,k)=>{headers[k]=v;});
  headers["content-length"]=String(body.length);
  res.writeHead(response.status,headers);
  res.end(body);
 });
 return new Promise(resolve=>server.listen(port,host,()=>{
  const actual=server.address().port;
  for(const name of [host,"localhost"])listenAuthorities.add(name+":"+actual);
  resolve({server,port:actual});
 }));
}

/**
 * Test control on a separate loopback listener; never part of the CirclePost
 * surface. POST /clock {"advanceSeconds":n} moves the harness clock forward
 * (retention and closure deadlines are evaluated against it); POST /restart
 * drops every execution and reopens storage. Requests are serialized with the
 * CirclePost listener only by Node's single thread: callers quiesce first.
 */
export function listenControl({restart,advance,now},{port=0,host="127.0.0.1",log=()=>{}}={}){
 const server=createServer(async(req,res)=>{
  const chunks=[];for await(const c of req)chunks.push(c);
  let status=200,body;
  try{
   if(req.method==="POST"&&req.url==="/clock"){
    const n=JSON.parse(Buffer.concat(chunks).toString("utf8")||"{}").advanceSeconds;
    if(!Number.isSafeInteger(n)||n<0)throw Error("advanceSeconds must be a non-negative integer");
    body={offset:await advance(n),now:now()};
   }else if(req.method==="POST"&&req.url==="/restart"){await restart();body={restarted:true,now:now()};}
   else if(req.method==="GET"&&req.url==="/clock")body={now:now()};
   else{status=404;body={error:"unknown control route"};}
  }catch(e){status=400;body={error:String(e.message)};}
  log({control:req.method+" "+req.url,status,...body});
  res.writeHead(status,{"content-type":"application/json","cache-control":"no-store"});
  res.end(JSON.stringify(body));
 });
 return new Promise(resolve=>server.listen(port,host,()=>resolve({server,port:server.address().port})));
}

// Command line: node server.mjs [--origin https://...] [--port N] [--dir path]
//   [--control-port N] (enables the loopback test control listener)
//   [--admission config.json] (enables CP-CA-001 client admission)
// CIRCLEPOST_LOCAL_RUNTIME=workerd serves the same surface from Cloudflare's
// runtime instead (workerd/launch.mjs); not with --admission.
// Real path: on macOS the temporary directory is reached through the
// /var -> /private/var link, and import.meta.url names the resolved file.
if(process.argv[1]&&import.meta.url===pathToFileURL(realpathSync(process.argv[1])).href){
 const arg=name=>{const i=process.argv.indexOf("--"+name);return i>0?process.argv[i+1]:undefined;};
 const origin=arg("origin")??"https://delivery.example:8443";
 const dir=arg("dir")??mkdtempSync(join(tmpdir(),"circlepost-s04-"));
 const capabilities=loadCapabilities(arg("capabilities")??new URL("../vendor/circlepost-spec/capabilities-core.json",import.meta.url));
 let offset=0;
 const now=()=>Math.floor(Date.now()/1000)+offset;
 const port=Number(arg("port")??0),log=entry=>console.log(JSON.stringify({kind:"request",...entry}));
 const runtime=process.env.CIRCLEPOST_LOCAL_RUNTIME??"node";
 let provider,listening;
 if(runtime==="workerd"){
  if(arg("admission"))throw Error("client admission runs on the Node harness only");
  const {startWorkerd}=await import("./workerd/launch.mjs");
  provider=await startWorkerd({origin,dir,offer:offerFrom(capabilities,origin),capabilities,port,offset:()=>offset,log});
  listening=provider.port;
 }else if(runtime==="node"){
  provider=createProvider({origin,dir,capabilities,clock:now,admission:arg("admission")?loadAdmission(arg("admission")):null});
  listening=(await listen(provider,{port,log})).port;
 }else throw Error("CIRCLEPOST_LOCAL_RUNTIME must be node or workerd");
 let control;
 if(arg("control-port")!==undefined){
  const c=await listenControl({restart:provider.restart,now,
   // workerd reads its clock offset at start.
   advance:async n=>{offset+=n;if(runtime==="workerd")await provider.restart();return offset;}},
   {port:Number(arg("control-port")),log:entry=>console.log(JSON.stringify({kind:"control",...entry}))});
  control="http://127.0.0.1:"+c.port;
 }
 // One machine-readable line for the client harness, then serve.
 console.log(JSON.stringify({kind:"circlepost-s04-local-provider",origin,runtime,listen:"http://127.0.0.1:"+listening,
  ...(control?{control}:{}),dir,conformance:"NOT_RUN",deployment:"NONE"}));
 const stop=async()=>{await provider.close();process.exit(0);};
 process.on("SIGINT",stop);process.on("SIGTERM",stop);
}
