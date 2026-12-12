// C03.4C.2 bounded private observation decoding. Not a public adapter:
// only the actual authenticated transport recipient/private binding may call
// this. Shape checking is NOT edge identity or provider authorization.
import {strictJSON} from "./strict-json.mjs";
import {classifyRawTarget} from "./http-auth.mjs";
export const MAX_ENVELOPE_BYTES=393216;
const fields=["method","rawTarget","externalOrigin","authority","httpVersion","headerOccurrences","body","operation"];
const kinds={getCapabilities:"discovery",provisionCircle:"provision",confirmCircleActivation:"activate",getCircleHead:"head",appendMessage:"append",fetchMessages:"fetch",leaveCircle:"leave",registerPushSubscription:"push-register",unregisterPushSubscription:"push-unregister",registerAuthorizationKeyRotation:"rotation-register",confirmAuthorizationKeyRotation:"rotation-confirm",abortCircleFormation:"abort"};
const fail=()=>{throw Error("invalid private observation");};
const ascii=v=>typeof v==="string"&&/^[\x20-\x7e]*$/.test(v)&&!/[^\x20-\x7e]/.test(v);
function decode64(s,cap){
 if(typeof s!=="string"||s.length>4*Math.ceil(cap/3)||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s)||/[^A-Za-z0-9+/=]/.test(s))fail();
 const b=atob(s);
 if(b.length>cap||btoa(b)!==s)fail();
 return Uint8Array.from(b,c=>c.charCodeAt(0));
}
export function decodeRelayObservation(bytes,origin){
 const v=strictJSON(bytes,{maxBytes:MAX_ENVELOPE_BYTES,maxDepth:8,maxMembers:16,maxItems:16384});
 if(!v||typeof v!=="object"||Array.isArray(v)||Object.keys(v).length!==fields.length||!fields.every(k=>Object.hasOwn(v,k)))fail();
 if(!ascii(v.method)||!ascii(v.rawTarget)||v.rawTarget.length>4096||v.externalOrigin!==origin||v.authority!==new URL(origin).host||v.httpVersion!=="1.1"||
    !Object.hasOwn(kinds,v.operation)||!Array.isArray(v.headerOccurrences))fail();
 const route=classifyRawTarget(v.method,v.rawTarget);
 if(route.kind!=="route"||route.route.kind!==kinds[v.operation])fail();
 let size=0;
 const headers=v.headerOccurrences.map(pair=>{
  if(!Array.isArray(pair)||pair.length!==2||typeof pair[0]!=="string"||typeof pair[1]!=="string"||
   !pair[0]||/[^!#$%&'*+.^_|~0-9A-Za-z\x60-]/.test(pair[0])||/[^\t\x20-\x7e\x80-\xff]/.test(pair[1]))fail();
  size+=pair[0].length+pair[1].length;if(size>16384)fail();
  return Object.freeze([...pair]);
 });
 const withContent=["provision","activate","abort","append","rotation-register","push-register"].includes(route.route.kind);
 const body=decode64(v.body,withContent?(route.route.kind==="append"?65536:16384):0);
 const facts=Object.freeze({method:v.method,rawTarget:v.rawTarget,externalOrigin:origin,authority:v.authority,httpVersion:"1.1",headerOccurrences:Object.freeze(headers)});
 return Object.freeze({route:route.route,operation:v.operation,raw(){
  const owned=new Uint8Array(body);
  // Authority comes from the authenticated PRIVATE caller, not v or these
  // booleans. This is a local integration candidate; no production Worker
  // path can call this adapter from an externally supplied Request.
  return {...facts,rawTargetPreserved:true,occurrencesPreserved:true,authorityAgrees:true,framingQualified:true,contentIsExact:true,
   body:owned.length?new ReadableStream({start(c){c.enqueue(owned);c.close();}}):null};
 }});
}
export function relayProblem(status=503,code="circlepost.delivery_service_unavailable"){
 const headers={"Cache-Control":"no-store","Content-Type":"application/problem+json"};
 let title="Request denied.";
 if(status===401){headers["WWW-Authenticate"]='CirclePost-Signature realm="circlepost-v1"';title=code==="circlepost.authentication_required"?"Authentication required.":"Authentication failed.";}
 if(status===404)title="Resource not found.";
 if(status===503)title="Provider unavailable.";
 return new Response(JSON.stringify({type:"about:blank",title,status,code}),{status,headers});
}
export async function boundedBytes(stream,max){
 if(!stream)return new Uint8Array(0);
 const reader=stream.getReader(),buffer=new Uint8Array(max);let n=0,done=false,chunks=0;
 try{for(;;){const r=await reader.read();if(r.done){done=true;return buffer.slice(0,n);}
  if(!(r.value instanceof Uint8Array)||++chunks>65537||r.value.length>max-n)fail();
  buffer.set(r.value,n);n+=r.value.length;
 }}finally{if(!done)try{void reader.cancel().catch(()=>{});}catch{}reader.releaseLock();}
}
