// Local provider harness. LOCAL TEST HARNESS ONLY — DO NOT DEPLOY.
//
// Serves the candidate components over real HTTP/1.1 on the
// loopback interface so that independent clients (the Circle SDK) can run
// two-endpoint Core/Pull interop against them:
//   - NamespaceAdmission (src/namespace-admission.mjs): first provision,
//     provider-assigned CircleIDs and the FormationID mapping;
//   - DeliveryStore (src/delivery-store.mjs): proof verification and
//     admission, activation/abort, head, append, fetch, leave, rotation.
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
import {NamespaceAdmission,initializeFreshNamespace,generateCircleID} from "../src/namespace-admission.mjs";
import {DeliveryStore} from "../src/delivery-store.mjs";
import {classifyRawTarget} from "../src/http-auth.mjs";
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

function problemResponse(status,code,retryAfter){
 const titles={401:"Authentication failed.",404:"Resource not found.",503:"Provider unavailable."};
 const headers={"Cache-Control":"no-store","Content-Type":"application/problem+json"};
 if(status===401)headers["WWW-Authenticate"]='CirclePost-Signature realm="circlepost-v1"';
 if((status===429||status===503)&&Number.isSafeInteger(retryAfter))headers["Retry-After"]=String(retryAfter);
 return new Response(JSON.stringify({type:"about:blank",title:titles[status]??"Request denied.",status,code}),{status,headers});
}
const deniedResponse=r=>problemResponse(r.status,r.code,r.retryAfter);
function jsonResponse(status,body){
 return new Response(JSON.stringify(body),{status,headers:{"Cache-Control":"no-store","Content-Type":"application/json"}});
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
 let circles,nsStorage,fresh,namespace,ready,admissionStorage,issue;
 const boot=()=>{
  circles=new Map();
  if(admission){admissionStorage=openStorage(join(dir,"admission.sqlite"));issue=createIssuer(admission,admissionStorage,authority);}
  fresh=!existsSync(nsFile);
  nsStorage=openStorage(nsFile);
  namespace=null;ready=null;
 };
 boot();
 const circleStorage=id=>{
  if(!circles.has(id))circles.set(id,{storage:openStorage(join(dir,"circle-"+id+".sqlite")),store:null});
  return circles.get(id);
 };
 // One store per Circle execution. After a revocation (any unqualified
 // fault) the next request gets a fresh execution, like an object restart.
 // Stores are keyed by the provider-assigned CircleID;
 // the namespace maps FormationID -> CircleID for the formation routes.
 const circleStore=(id,formationID)=>{
  const c=circleStorage(id);
  if(!c.store)c.store=new DeliveryStore(c.storage,sample,{circleID:id,formationID,offer});
  return c;
 };
 const deliver=async({circleID,formationID},envelope)=>{
  const c=circleStore(circleID,formationID);
  const result=await c.store.commitReservedFirstProvision(envelope);
  // The committed execution continues serving existing requests.
  if(result?.kind!=="committed-first-provision")c.store=null;
  return result;
 };
 const retire=async({circleID,formationID})=>circleStore(circleID,formationID).store.retireCommittedCircle();
 async function openNamespace(){
  if(fresh&&!ready)ready=initializeFreshNamespace(nsStorage,offer,sample,{admission:admission!==null});
  await ready;
  if(!namespace){
   namespace=new NamespaceAdmission(nsStorage,offer,sample,deliver,retire,generateCircleID,
    {admission:admission&&{verifyToken,newCirclesPerHour:admission.newCirclesPerHour}});
   const opened=namespace.openExisting();
   if(opened.kind!=="namespace-open"){namespace=null;return null;}
  }
  return namespace;
 }

 async function existing(id,formationID,raw){
  const c=circleStore(id,formationID);
  try{await c.store.openExisting();}catch{c.store=null;return problemResponse(503,"circlepost.delivery_service_unavailable");}
  const response=await c.store.handleExistingRequest(raw);
  if(response.status===503)c.store=null;
  return response;
 }

 /** Handles one RawIngress (src/http-auth.d.mts) and returns a Response. */
 async function handle(raw){
  if(admission&&raw.method==="POST"&&raw.rawTarget==="/v1/admission/tokens"){
   const body=raw.body?new Uint8Array(await new Response(raw.body).arrayBuffer()):null;
   let result;
   try{result=issue(raw,body,clock());}catch{return problemResponse(503,"circlepost.delivery_service_unavailable");}
   return result.kind==="issued"?jsonResponse(200,result.body):deniedResponse(result);
  }
  const classified=classifyRawTarget(raw.method,raw.rawTarget);
  if(classified.kind!=="route")return deniedResponse(classified);
  const route=classified.route;
  if(route.kind==="discovery")return jsonResponse(200,discovered);
  if(route.kind==="push-register"||route.kind==="push-unregister")return problemResponse(404,"circlepost.resource_not_found");
  const ns=await openNamespace();
  if(!ns)return problemResponse(503,"circlepost.delivery_service_unavailable");
  const formationRoute=route.formationID!==undefined;
  const found=formationRoute?ns.lookupFormation(route.formationID):ns.lookupCircle(route.circleID);
  if(found.kind!==(formationRoute?"namespace-formation":"namespace-circle")){namespace=null;return deniedResponse(found);}
  if(found.phase==="committed")return existing(found.circleID,found.formationID,raw);
  if(found.phase==="absent"&&route.kind==="provision"){
   const result=await ns.provision(raw);
   if(result.kind==="provisioned"){
    const {kind,status,...body}=result;
    return jsonResponse(201,{circleID:body.circleID,state:body.state,rosterCommitment:body.rosterCommitment,
     rosterSize:body.rosterSize,confirmationsReceived:body.confirmationsReceived,formationID:body.formationID,
     expiresAt:body.expiresAt,formationOutcome:body.formationOutcome});
   }
   if(result.status===503)namespace=null;
   return deniedResponse(result);
  }
  // No key can be resolved for a formation or Circle without a current record.
  if(found.phase==="absent")return problemResponse(401,"circlepost.authentication_failed");
  return problemResponse(503,"circlepost.delivery_service_unavailable");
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
   response=raw?await provider.handle(raw):problemResponse(413,"circlepost.payload_too_large");
  }catch{
   response=problemResponse(503,"circlepost.delivery_service_unavailable");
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
    body={offset:advance(n),now:now()};
   }else if(req.method==="POST"&&req.url==="/restart"){restart();body={restarted:true,now:now()};}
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
// Real path: on macOS the temporary directory is reached through the
// /var -> /private/var link, and import.meta.url names the resolved file.
if(process.argv[1]&&import.meta.url===pathToFileURL(realpathSync(process.argv[1])).href){
 const arg=name=>{const i=process.argv.indexOf("--"+name);return i>0?process.argv[i+1]:undefined;};
 const origin=arg("origin")??"https://delivery.example:8443";
 const dir=arg("dir")??mkdtempSync(join(tmpdir(),"circlepost-s04-"));
 const capabilities=loadCapabilities(arg("capabilities")??new URL("../vendor/circlepost-spec/capabilities-core.json",import.meta.url));
 let offset=0;
 const now=()=>Math.floor(Date.now()/1000)+offset;
 const admission=arg("admission")?loadAdmission(arg("admission")):null;
 const provider=createProvider({origin,dir,capabilities,clock:now,admission});
 const {port}=await listen(provider,{port:Number(arg("port")??0),log:entry=>console.log(JSON.stringify({kind:"request",...entry}))});
 let control;
 if(arg("control-port")!==undefined){
  const c=await listenControl({restart:provider.restart,advance:n=>(offset+=n),now},
   {port:Number(arg("control-port")),log:entry=>console.log(JSON.stringify({kind:"control",...entry}))});
  control="http://127.0.0.1:"+c.port;
 }
 // One machine-readable line for the client harness, then serve.
 console.log(JSON.stringify({kind:"circlepost-s04-local-provider",origin,listen:"http://127.0.0.1:"+port,
  ...(control?{control}:{}),dir,conformance:"NOT_RUN",deployment:"NONE"}));
 const stop=()=>{provider.close();process.exit(0);};
 process.on("SIGINT",stop);process.on("SIGTERM",stop);
}
