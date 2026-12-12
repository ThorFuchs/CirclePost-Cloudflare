// C03.4C.3A: strict native Cloudflare outer relay identity candidate.
// Only call at an admitted inbound Worker fetch entry, never on a caller-
// constructed Request or on arbitrary service-binding input. Local tests
// inject synthetic request.cf; actual provenance/no bypass are C.3B gates.
// This module confers NO Circle, membership, clock or execution authority.
export const PROBE_PATH="/internal/c03-4c3-probe";
export const PROBE_LIMIT=32;
export const PROBE_MAX_BYTES=8192; // bounded synthetic fixture only
const hex64=v=>typeof v==="string"&&v.length===64&&/^[0-9a-f]{64}$/.test(v);
const hex40=v=>typeof v==="string"&&v.length===40&&/^[0-9a-f]{40}$/.test(v);
const runID=v=>typeof v==="string"&&v.length===24&&/^[0-9a-f]{24}$/.test(v);
export function canonicalDNSOrigin(s){
 if(typeof s!=="string"||s.length>512)return false;
 try{
  const u=new URL(s);
  // Only DNS HTTPS on default port in the isolated qualification profile.
  return u.protocol==="https:"&&u.origin===s&&u.port===""&&u.hostname.includes(".")&&
   !/^[0-9.]+$/.test(u.hostname)&&u.hostname.length<=253&&u.hostname.split(".").every(l=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l));
 }catch{return false;}
}
// Wall-clock stop guard for the disposable probe ONLY. Not CirclePost trusted time.
// An operator must independently remove/disable the route at window end.
function second(s){
 if(typeof s!=="string"||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s))return null;
 const n=Date.parse(s);return Number.isFinite(n)&&new Date(n).toISOString().replace(".000Z","Z")===s?n:null;
}
export function probeWindow(start,end){
 const a=second(start),b=second(end);
 return a!==null&&b!==null&&b>a&&b-a<=7200000?Object.freeze({start:a,end:b}):null;
}
export function withinProbeWindow(p,now=Date.now()){return !!p&&Number.isFinite(now)&&now>=p.window.start&&now<p.window.end;}
const probeFields=["CIRCLEPOST_PROBE_BACKEND_ORIGIN","CIRCLEPOST_PROBE_EXTERNAL_ORIGIN","CIRCLEPOST_PROBE_GATEWAY_CERT_SHA256","CIRCLEPOST_PROBE_BODY_SHA256","CIRCLEPOST_PROBE_SOURCE_TREE","CIRCLEPOST_PROBE_RUN_ID","CIRCLEPOST_PROBE_NOT_BEFORE","CIRCLEPOST_PROBE_NOT_AFTER"];
export function readProbePolicy(env){
 if(env?.CIRCLEPOST_QUALIFICATION_MODE!=="C034C3_PROBE_ONLY")return null;
 const v=Object.fromEntries(probeFields.map(k=>[k,env[k]]));
 if(!canonicalDNSOrigin(v.CIRCLEPOST_PROBE_BACKEND_ORIGIN)||!canonicalDNSOrigin(v.CIRCLEPOST_PROBE_EXTERNAL_ORIGIN)||
  v.CIRCLEPOST_PROBE_BACKEND_ORIGIN===v.CIRCLEPOST_PROBE_EXTERNAL_ORIGIN||!hex64(v.CIRCLEPOST_PROBE_GATEWAY_CERT_SHA256)||
  !hex64(v.CIRCLEPOST_PROBE_BODY_SHA256)||!hex40(v.CIRCLEPOST_PROBE_SOURCE_TREE)||!runID(v.CIRCLEPOST_PROBE_RUN_ID))return null;
 const window=probeWindow(v.CIRCLEPOST_PROBE_NOT_BEFORE,v.CIRCLEPOST_PROBE_NOT_AFTER);
 if(!window)return null;
 // Fail closed on ANY unexpected binding, not merely known production names.
 // Do not access the private binding here. External binding inventory
 // and alternate invocation paths still require actual platform evidence.
 const allowed=new Set([...probeFields,"CIRCLEPOST_QUALIFICATION_MODE","PROBE"]);
 if(Object.keys(env).some(k=>!allowed.has(k)))return null;
 return Object.freeze({backend:v.CIRCLEPOST_PROBE_BACKEND_ORIGIN,external:v.CIRCLEPOST_PROBE_EXTERNAL_ORIGIN,
  gatewayPin:v.CIRCLEPOST_PROBE_GATEWAY_CERT_SHA256,bodyPin:v.CIRCLEPOST_PROBE_BODY_SHA256,sourceTree:v.CIRCLEPOST_PROBE_SOURCE_TREE,runID:v.CIRCLEPOST_PROBE_RUN_ID,window});
}
export function admitProbeTransport(request,policy){
 if(!policy)return false;
 try{
  // Compare exact *outer* route. This is not the CirclePost signed target.
  // Never recover external origin or identity from caller-provided headers.
  if(request.method!=="POST"||request.url!==policy.backend+PROBE_PATH)return false;
  const cf=request.cf,tls=cf?.tlsClientAuth;
  if(!tls||tls.certPresented!=="1"||tls.certVerified!=="SUCCESS"||tls.certRevoked!=="0"||
   !hex64(tls.certFingerprintSHA256)||tls.certFingerprintSHA256!==policy.gatewayPin||
   cf.tlsVersion!=="TLSv1.3"||cf.httpProtocol!=="HTTP/1.1")return false;
  return true;
 }catch{return false;}
}
export function probeFraming(request){
 const h=request.headers;
 if(h.get("content-type")!=="application/json"||h.get("cache-control")!=="no-store")return null;
 for(const k of ["content-encoding","transfer-encoding","trailer","expect","upgrade","authorization","cookie","range"])if(h.has(k))return null;
 for(const [k] of h)if(k.startsWith("if-"))return null;
 const raw=h.get("content-length");
 if(raw===null)return Object.freeze({length:null}); // bound actual stream
 if(!/^[1-9][0-9]{0,4}$/.test(raw)||Number(raw)>PROBE_MAX_BYTES)return null;
 return Object.freeze({length:Number(raw)});
}
export async function sha256hex(bytes){
 return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),x=>x.toString(16).padStart(2,"0")).join("");
}
