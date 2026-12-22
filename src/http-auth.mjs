// I01-C03.1 internal component. NOT a public Worker route or a trusted
// TLS ingress implementation. The caller must be an admitted transport
// adapter preserving raw facts; no untrusted request can assert these flags.
// Real Ed25519 / RFC 9421 / RFC 9530 verification, separate from lifecycle,
// time, nonce admission, namespace custody and operation/output authorization.
import {ed25519} from "@noble/curves/ed25519.js";

const MAX_TIME=253402300799, MAX_UINT64=18446744073709551615n;
const ID=/^[A-Za-z0-9_-]{21}[AQgw]$/;
const MID=/^m1\.(0|[1-9][0-9]{0,11})\.[A-Za-z0-9_-]{21}[AQgw]$/;
const LABEL="[a-z*][a-z0-9_.*-]*";
const encoder=new TextEncoder();
const records=new WeakMap();
const unavailable=()=>deny(503,"delivery_service_unavailable");
const invalid=()=>deny(400,"invalid_request");
const failed=()=>deny(401,"authentication_failed");
function deny(status,code){
 return Object.freeze({kind:"denied",status,code:"circlepost."+code,headers:Object.freeze({"Cache-Control":"no-store",...(status===401?{"WWW-Authenticate":'CirclePost-Signature realm="circlepost-v1"'}:{})})});
}
const missing=()=>deny(404,"resource_not_found");
const bad=()=>{throw Error("invalid CirclePost request");};
const isID=v=>typeof v==="string"&&v.length===22&&ID.test(v);
const eq=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
const trimOWS=s=>s.replace(/^[ \t]+|[ \t]+$/g,"");
function b64(bytes){let s="";for(const b of bytes)s+=String.fromCharCode(b);return btoa(s);}
function parseByteSequence(s,n){
 if(typeof s!=="string"||!/^:[A-Za-z0-9+/]+={0,2}:$/.test(s)||s.slice(-1)!==":")bad();
 const raw=s.slice(1,-1),bare=raw.replace(/=+$/,"");
 let bytes;
 try{bytes=Uint8Array.from(atob(bare+"=".repeat((4-bare.length%4)%4)),c=>c.charCodeAt(0));}catch{bad();}
 if(bytes.length!==n||b64(bytes).replace(/=+$/,"")!==bare)bad();
 // RFC structured fields byte sequences can omit trailing base64 padding.
 // If padding is supplied, require the correct amount.
 if(raw.includes("=")&&raw!==b64(bytes))bad();
 return bytes;
}
function canonicalOrigin(v){
 try{const u=new URL(v);return typeof v==="string"&&v.length<=512&&u.protocol==="https:"&&u.origin===v?u.host:null;}catch{return null;}
}
function uint(s,max=MAX_UINT64){
 return typeof s==="string"&&s.length<=20&&/^(0|[1-9][0-9]*)$/.test(s)&&!/[^0-9]/.test(s)&&BigInt(s)<=max;
}
const receipts=new Set(["receipts","delivery-receipts","read-receipts","endpoint-receipts","acknowledgements","acks","cursors","read-markers"]);
const routeTable=[
 ["GET",["v1","capabilities"],"discovery"],
 // Formation operations are scoped by the client FormationID.
 ["PUT",["v1","formations",":formationID"],"provision"],
 ["POST",["v1","formations",":formationID","activation"],"activate"],
 ["POST",["v1","formations",":formationID","formation-abort"],"abort"],
 ["GET",["v1","circles",":circleID","head"],"head"],
 ["POST",["v1","circles",":circleID","messages"],"append"],
 ["GET",["v1","circles",":circleID","messages"],"fetch"],
 ["POST",["v1","circles",":circleID","leave"],"leave"],
 ["PUT",["v1","circles",":circleID","members",":memberID","authorization-key-rotations",":keyID"],"rotation-register"],
 ["POST",["v1","circles",":circleID","members",":memberID","authorization-key-rotations",":keyID","confirm"],"rotation-confirm"],
 ["PUT",["v1","circles",":circleID","push-subscriptions",":subscriptionID"],"push-register"],
 ["DELETE",["v1","circles",":circleID","push-subscriptions",":subscriptionID"],"push-unregister"]
];
const withContent=new Set(["provision","activate","abort","append","rotation-register","push-register"]);
export function classifyRawTarget(method,target){
 if(typeof target!=="string")return invalid();
 if(target.length>4096)return deny(414,"invalid_request");
 if(typeof method!=="string"||!method||/[^!#$%&'*+.^_|~0-9A-Za-z\x60-]/.test(method))return invalid();
 const pieces=target.split("?"),path=pieces[0],query=pieces[1];
 if(pieces.length>2||!path.startsWith("/")||path.includes("//")||/[^A-Za-z0-9_/-]/.test(path)||
  (query!==undefined&&(!query||/[^A-Za-z0-9_=&-]/.test(query))))return invalid();
 const seg=path.slice(1).split("/");
 if(seg[0]==="v1"&&seg[1]==="circles"&&seg[2]&&
  ((seg[3]==="welcomes"&&(seg.length===4||(seg.length===5&&seg[4]==="")))||seg.slice(3).some(s=>receipts.has(s))))return missing();
 for(const [m,pattern,kind] of routeTable){
  if(method!==m||pattern.length!==seg.length||!pattern.every((s,i)=>s.startsWith(":")||s===seg[i]))continue;
  const route={kind,method,target};
  for(let i=0;i<pattern.length;i++)if(pattern[i].startsWith(":")){
   if(!isID(seg[i]))return invalid();route[pattern[i].slice(1)]=seg[i];
  }
  if(kind==="fetch"){
   const match=/^after=(0|[1-9][0-9]*)(?:&limit=([1-9][0-9]*))?$/.exec(query??"");
   if(!match||match[0]!==query||!uint(match[1]))return invalid();
   route.after=match[1];route.limit=match[2];
  }else if(kind==="append"){
   const match=/^atHead=(0|[1-9][0-9]*)$/.exec(query??"");
   if(!match||match[0]!==query||!uint(match[1],MAX_UINT64-1n))return invalid();
   route.atHead=match[1];
  }else if(query!==undefined)return invalid();
  return Object.freeze({kind:"route",route:Object.freeze(route)});
 }
 return missing();
}
// Internal header occurrence transport: strings are exact Latin-1 octet
// views, not WHATWG Headers values. Adapter must account for HTTP pseudo
// fields / framing and establish the authority separately at first ingress.
function collectHeaders(raw,host){
 if(!Array.isArray(raw.headerOccurrences))return invalid();
 const map=new Map();let total=0;
 for(const entry of raw.headerOccurrences){
  if(!Array.isArray(entry)||entry.length!==2)return invalid();
  const [name,value]=entry;
  if(typeof name!=="string"||typeof value!=="string"||!name||/[^!#$%&'*+.^_|~0-9A-Za-z\x60-]/.test(name)||
   /[^\t\x20-\x7e\x80-\xff]/.test(value))return invalid();
  total+=name.length+value.length;if(total>16384)return deny(431,"invalid_request");
  const key=name.toLowerCase(),list=map.get(key)??[];list.push(trimOWS(value));map.set(key,list);
 }
 const hosts=map.get("host")??[];
 if(raw.httpVersion==="1.1"&&hosts.length!==1)return invalid();
 if(hosts.length>1||(hosts.length&&hosts[0]!==host))return invalid();
 // The adapter provides the authenticated canonical :authority for HTTP/2/3.
 if(!["1.1","2","3"].includes(raw.httpVersion)||raw.authority!==host)return invalid();
 return {kind:"headers",map};
}
function getOne(map,name){const values=map.get(name);if(values?.length!==1)bad();return values[0];}
function timestamp(s){
 // RFC Structured Fields integer syntax, then CirclePost exact nonnegative UTC domain.
 if(!/^-?[0-9]{1,15}$/.test(s)||/[^0-9-]/.test(s))bad();
 const n=Number(s);if(!Number.isSafeInteger(n)||n<0||n>MAX_TIME)bad();return n;
}
function signatureParameters(value,route){
 // Restricted SF profile parser, not a general-purpose SF implementation.
 // Parse the exact ordered component/parameter grammar. Reconstruct the
 // RFC 9421 canonical @signature-params, never sign a normalized URI.
 const prefix=new RegExp("^("+LABEL+")=\\(").exec(value);if(!prefix)bad();
 const label=prefix[1];let rest=value.slice(prefix[0].length);
 const components=['"@method"','"@target-uri"','"circlepost-member-id"'];
 if(withContent.has(route.kind))components.push('"content-digest";sf','"content-type"');
 if(route.kind==="append")components.push('"circlepost-message-id"');
 rest=rest.replace(/^ */,"");
 for(let i=0;i<components.length;i++){
  const comp=components[i];
  if(comp==='"content-digest";sf'){
   const sf=/^"content-digest"; *sf(?:=\?1)?/.exec(rest);if(!sf)bad();rest=rest.slice(sf[0].length);
  }else{
   if(!rest.startsWith(comp))bad();rest=rest.slice(comp.length);
  }
  if(i<components.length-1){const space=/^ +/.exec(rest);if(!space)bad();rest=rest.slice(space[0].length);}
 }
 const tail=/^ *\); *created=(-?[0-9]{1,15}); *expires=(-?[0-9]{1,15}); *keyid="([A-Za-z0-9_-]{22})"; *nonce="([A-Za-z0-9_-]{22})"; *tag="circlepost-v1"$/.exec(rest);
 if(!tail||tail[0]!==rest||!isID(tail[3])||!isID(tail[4]))bad();
 const createdAt=timestamp(tail[1]),expiresAt=timestamp(tail[2]);
 const params="("+components.join(" ")+");created="+createdAt+";expires="+expiresAt+';keyid="'+tail[3]+'";nonce="'+tail[4]+'";tag="circlepost-v1"';
 return {label,createdAt,expiresAt,keyID:tail[3],nonce:tail[4],params};
}
// CP-AP-001 §13: a comma in Content-Type counts as a repeated field, so it is a
// generic 400 and not an unsupported media type.
export const repeatsContentType=values=>values!==undefined&&(values.length>1||values.some(v=>v.includes(",")));
/**
 * CP-AP-001 §13 message framing. `cap` is the largest content of the operation,
 * 0 without content. Resolves to the announced length, or null if there is none.
 */
export function framing(map,cap){
 for(const k of ["content-length","transfer-encoding"])if((map.get(k)?.length??0)>1)return invalid();
 if(map.has("transfer-encoding")&&(cap===0||map.has("content-length")))return invalid();
 if(!map.has("content-length"))return {kind:"framing",length:null};
 const value=map.get("content-length")[0];
 if(!/^(0|[1-9][0-9]*)$/.test(value)||/[^0-9]/.test(value))return invalid();
 if(value.length>5||Number(value)>cap)return cap?deny(413,"payload_too_large"):invalid();
 return {kind:"framing",length:Number(value)};
}
function proofSyntax(map,route){
 for(const k of map.keys())if(["authorization","cookie","range","content-encoding","trailer"].includes(k)||k.startsWith("if-"))return invalid();
 if(repeatsContentType(map.get("content-type")))return invalid();
 const bodyRequired=withContent.has(route.kind),cap=bodyRequired?(route.kind==="append"?65536:16384):0;
 const framed=framing(map,cap);if(framed.kind!=="framing")return framed;
 const length=framed.length;
 if(bodyRequired){
  if(map.get("content-type")?.[0]!== (route.kind==="append"?"application/octet-stream":"application/json"))return deny(415,"unsupported_media_type");
  if(length===0)return invalid();
 }else if(map.has("content-type")||map.has("content-digest"))return invalid();
 if(route.kind!=="append"&&map.has("circlepost-message-id"))return invalid();
 let messageID;
 // §13: a repeated proof field, also by a comma, is invalid proof. That is
 // decided below, after framing, media type and the presence of a proof.
 const messageIDs=map.get("circlepost-message-id")??[],repeatedID=messageIDs.length>1||messageIDs.some(v=>v.includes(","));
 if(route.kind==="append"&&!repeatedID){
  messageID=messageIDs[0];const match=typeof messageID==="string"?MID.exec(messageID):null;
  if(!match||match[0]!==messageID||Number(match[1])>MAX_TIME-86400)return invalid();
 }
 if(route.kind==="discovery")return {kind:"public",cap,length};
 const required=["circlepost-member-id","signature-input","signature"];
 if(required.every(k=>!map.has(k)))return deny(401,"authentication_required");
 try{
  if(repeatedID)bad();
  const memberID=getOne(map,"circlepost-member-id");
  if(!isID(memberID)||(route.memberID!==undefined&&route.memberID!==memberID))bad();
  const parsed=signatureParameters(getOne(map,"signature-input"),route);
  if(route.kind==="rotation-confirm"&&route.keyID!==parsed.keyID)bad();
  const signatureField=getOne(map,"signature"),signatureMatch=new RegExp("^("+LABEL+")=(:[A-Za-z0-9+/]+={0,2}:)$").exec(signatureField);
  if(!signatureMatch||signatureMatch[0]!==signatureField||signatureMatch[1]!==parsed.label)bad();
  const signature=parseByteSequence(signatureMatch[2],64);
  let digest,contentType;
  if(bodyRequired){
   const digestField=getOne(map,"content-digest"),match=/^sha-256=(:[A-Za-z0-9+/]+={0,2}:)$/.exec(digestField);
   if(!match||match[0]!==digestField)bad();
   digest=parseByteSequence(match[1],32);contentType=getOne(map,"content-type");
  }
  return {kind:"syntax",cap,length,memberID,messageID,digest,contentType,signature,...parsed};
 }catch{return failed();}
}
async function collectBody(stream,cap,length){
 if(stream==null)return length===null||length===0?{kind:"body",bytes:new Uint8Array(0)}:invalid();
 if(typeof stream.getReader!=="function")return unavailable();
 const reader=stream.getReader();const buffer=new Uint8Array(cap);
 let n=0,chunks=0,done=false;
 try{
  for(;;){
   const next=await reader.read();
   if(next.done){done=true;break;}
   if(!(next.value instanceof Uint8Array))return unavailable();
   // An adversarial adapter may yield arbitrarily many empty fragments.
   if(++chunks>65537)return unavailable();
   if(next.value.byteLength>cap-n)return cap?deny(413,"payload_too_large"):invalid();
   buffer.set(next.value,n);n+=next.value.byteLength;
  }
  if(length!==null&&length!==n)return invalid();
  return {kind:"body",bytes:buffer.slice(0,n)};
 }catch{return unavailable();}
 finally{
  if(!done)try{void reader.cancel().catch(()=>{});}catch{}
  reader.releaseLock();
 }
}
export function strictlyValidPublicKey(bytes){
 if(!(bytes instanceof Uint8Array)||bytes.length!==32)return false;
 try{
  const owned=new Uint8Array(bytes),point=ed25519.Point.fromBytes(owned,false);
  point.assertValidity();
  return !point.equals(ed25519.Point.ZERO)&&point.isTorsionFree()&&eq(point.toBytes(),owned);
 }catch{return false;}
}
function signatureBase(route,origin,p){
 const lines=['"@method": '+route.method,'"@target-uri": '+origin+route.target,'"circlepost-member-id": '+p.memberID];
 if(p.digest)lines.push('"content-digest";sf: sha-256=:'+b64(p.digest)+':','"content-type": '+p.contentType);
 if(route.kind==="append")lines.push('"circlepost-message-id": '+p.messageID);
 lines.push('"@signature-params": '+p.params);
 return encoder.encode(lines.join("\n"));
}
/**
 * Verify only an EXISTING Circle's key. resolveExistingKey is an internal
 * read-only scoped resolver, not an arbitrary HTTP adapter. No submitted
 * body-key fallback, nonce write, Circle creation, or authorization here.
 * No call may treat this result as time-/lifecycle-/execution-qualified.
 */
export async function verifyExistingRequest(raw,pinnedOrigin,resolveExistingKey){
 return verifyScopedRequest(raw,pinnedOrigin,resolveExistingKey,false);
}
// Internal cryptographic candidate only. The namespace owner supplies
// the only first-provision resolver, after authoritative non-reservation
// (or private exact in-flight reservation delivery to its Circle).
// A valid token here is NOT a durable reservation or proof admission.
export async function verifyInitialProvisionCandidate(raw,pinnedOrigin,resolveCreatorCandidate){
 return verifyScopedRequest(raw,pinnedOrigin,resolveCreatorCandidate,true);
}
// Shared bounded, nondisclosing preflight: no key or namespace lookup,
// no token, no admission. The private router calls this before custody
// lookup; the actual scoped verifier repeats the checks on owned bytes.
// Discovery passes with route kind "discovery"; it has no proof.
export async function preflightRawRequest(raw,pinnedOrigin){
 const inspected=await inspectScopedRaw(raw,pinnedOrigin,false);
 return inspected.kind==="inspected"?Object.freeze({kind:"preflight",route:inspected.route,body:inspected.bytes}):inspected;
}
async function inspectScopedRaw(raw,pinnedOrigin,initial){
 const host=canonicalOrigin(pinnedOrigin);
 if(!host||!raw||raw.externalOrigin!==pinnedOrigin||raw.rawTargetPreserved!==true||raw.occurrencesPreserved!==true||
  raw.authorityAgrees!==true||raw.framingQualified!==true||raw.contentIsExact!==true)return unavailable();
 const routed=classifyRawTarget(raw.method,raw.rawTarget);
 // Unassigned paths return before reading any body or resolving any key.
 // Header size bound still applies at the original adapter (C03.4).
 const headers=collectHeaders(raw,host);if(headers.kind!=="headers")return headers;
 if(routed.kind!=="route")return routed;
 const route=routed.route;
 if(initial&&route.kind!=="provision")return failed();
 const p=proofSyntax(headers.map,route);if(p.kind!=="syntax"&&p.kind!=="public")return p;
 const body=await collectBody(raw.body,p.cap,p.length);if(body.kind!=="body")return body;
 const bytes=body.bytes;
 if(withContent.has(route.kind)&&bytes.length===0)return invalid();
 if(p.digest){
  let digest;try{digest=new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));}catch{return unavailable();}
  if(!eq(digest,p.digest))return failed();
 }
 return {kind:"inspected",route,p,bytes};
}
async function verifyScopedRequest(raw,pinnedOrigin,resolveKey,initial){
 const inspected=await inspectScopedRaw(raw,pinnedOrigin,initial);
 if(inspected.kind!=="inspected")return inspected;
 const {route,p,bytes}=inspected;
 if(p.kind==="public")return unavailable(); // discovery carries no proof to verify
 // Formation routes carry a FormationID scope; all other routes a provider-assigned CircleID scope.
 const scope=Object.freeze(route.formationID!==undefined?{origin:pinnedOrigin,formationID:route.formationID,memberID:p.memberID,keyID:p.keyID}:{origin:pinnedOrigin,circleID:route.circleID,memberID:p.memberID,keyID:p.keyID});
 if(typeof resolveKey!=="function")return unavailable();
 let record;
 try{
  // Existing resolver can NEVER see submitted key bytes.
  record=initial?await resolveKey(scope,new Uint8Array(bytes)):await resolveKey(scope);
 }catch{return unavailable();}
 if(!record||!Object.keys(scope).every(k=>record[k]===scope[k])||record.algorithm!=="ed25519"||!(record.publicKey instanceof Uint8Array)||record.publicKey.length!==32)return failed();
 const key=new Uint8Array(record.publicKey);
 if(!strictlyValidPublicKey(key))return failed();
 try{if(!ed25519.verify(p.signature,signatureBase(route,pinnedOrigin,p),key,{zip215:false}))return failed();}catch{return failed();}
 // Opaque local receipt of cryptographic verification. This is not a
 // persisted ticket or admission grant. The only holder is internal code.
 const token=Object.freeze({});
 records.set(token,{scope,route,verificationMode:initial?"initial-candidate":"existing",createdAt:p.createdAt,expiresAt:p.expiresAt,nonce:p.nonce,messageID:p.messageID,body:bytes,publicKey:key});
 return Object.freeze({kind:"verified-request",token});
}
/** One-use extraction of the exact signed request, not proof admission.
 * C03.2 must consume this internally and bind it to current key/time/lifecycle.
 * This module retains no mutable caller-owned body/key alias.
 */
export function takeVerifiedRequest(token){
 if(!token||typeof token!=="object")return null;
 const r=records.get(token);if(!r)return null;
 records.delete(token);return Object.freeze({...r,body:new Uint8Array(r.body),publicKey:new Uint8Array(r.publicKey)});
}
