// C03.3C.2: bounded, pure provider-facing formation descriptor validation.
// No storage, proof verification, namespace reservation, or provision API.
// C is an opaque commitment: validate its encoding, never inspect local MLS
// context. Only D and C feed R, using the exact CP-FP-001 §4.2 domain.
import {strictJSON} from "./strict-json.mjs";
import {strictlyValidPublicKey} from "./http-auth.mjs";
import {MAX_UTC_SECOND} from "./service-offer.mjs";
const encoder=new TextEncoder();
// FP-001 §4.2: seven-field D; no client CircleID.
const D_FIELDS=["creatorMemberID","expiresAt","formationID","formationProfile","issuedAt","deliveryOrigin","roster"];
const FULL_FIELDS=[...D_FIELDS,"formationContextCommitment","rosterCommitment"];
const isObject=v=>v!==null&&typeof v==="object"&&!Array.isArray(v);
const exactFields=(v,keys)=>isObject(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const denied=(status,code)=>Object.freeze({kind:"denied",status,code:"circlepost."+code});
const invalid=()=>denied(400,"invalid_request");
const semantic=()=>denied(422,"semantic_error");
const unavailable=()=>denied(503,"delivery_service_unavailable");
const eq=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
const isTime=v=>Number.isSafeInteger(v)&&v>=0&&v<=MAX_UTC_SECOND;
function b64url(bytes){
 let binary="";for(const b of bytes)binary+=String.fromCharCode(b);
 return btoa(binary).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
}
function decodeCanonical(s,n){
 if(typeof s!=="string"||s.length!==Math.ceil(n*4/3)||!/^[A-Za-z0-9_-]+$/.test(s)||/[^A-Za-z0-9_-]/.test(s))return null;
 try{
  const raw=Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
  return raw.length===n&&b64url(raw)===s?raw:null;
 }catch{return null;}
}
function originValid(s){
 if(typeof s!=="string"||!s.length||s.length>512||/[^\x21-\x7e]/.test(s))return false;
 try{const u=new URL(s);return u.protocol==="https:"&&u.origin===s;}catch{return false;}
}
// This is the RFC 8785 serialization for this bounded JSON subset only:
// strict scalar UTF-8 strings, nonnegative safe integer values, closed
// ASCII field names and no host floats. No general JCS support claimed.
function canonical(v){
 if(Array.isArray(v))return "["+v.map(canonical).join(",")+"]";
 if(isObject(v))return "{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canonical(v[k])).join(",")+"}";
 return JSON.stringify(v);
}
function freezeTree(v){
 if(v!==null&&typeof v==="object"){for(const x of Object.values(v))freezeTree(x);Object.freeze(v);}
 return v;
}
// Validate representation/closed wire shape independently of semantic
// current-formation checks. Existing authorized nonidentical canonical
// bodies are conflicts, not fresh provision attempts.
function parseShape(bytes,full,initialSemanticSize=false){
 let v;
 try{v=strictJSON(bytes);}catch{return null;}
 if(!exactFields(v,full?FULL_FIELDS:D_FIELDS)||
   typeof v.creatorMemberID!=="string"||typeof v.formationID!=="string"||
   typeof v.deliveryOrigin!=="string"||v.formationProfile!=="circlepost-formation-async-v1"||
   !isTime(v.issuedAt)||!isTime(v.expiresAt)||!Array.isArray(v.roster)||(!initialSemanticSize&&(v.roster.length<2||v.roster.length>8))||
   (full&&(typeof v.formationContextCommitment!=="string"||typeof v.rosterCommitment!=="string")))return null;
 for(const member of v.roster){
  if(!exactFields(member,["memberID","authorizationKey"])||typeof member.memberID!=="string"||
     !exactFields(member.authorizationKey,["algorithm","keyID","publicKey"])||
     member.authorizationKey.algorithm!=="ed25519"||typeof member.authorizationKey.keyID!=="string"||
     typeof member.authorizationKey.publicKey!=="string")return null;
 }
 if(!eq(encoder.encode(canonical(v)),bytes))return null;
 return freezeTree(v);
}
export function canonicalProvisionShape(bytes){return parseShape(bytes,true)!==null;}
// Complete content validation; pure candidate facts only. No submitted
// key can be used by the existing-key verifier through this module.
export async function validateProvisionBody(bytes){
 const full=parseShape(bytes,true,true);
 if(!full)return invalid();
 // RL §2: a validly signed descriptor with an out-of-range roster
 // receives a semantic 422, not a malformed-representation 400.
 if(full.roster.length<2||full.roster.length>8)return semantic();
 const D=Object.fromEntries(D_FIELDS.map(k=>[k,full[k]]));
 if(!decodeCanonical(D.formationID,16)||
    !decodeCanonical(D.creatorMemberID,16)||!originValid(D.deliveryOrigin)||
    !decodeCanonical(full.formationContextCommitment,32)||!decodeCanonical(full.rosterCommitment,32)||
    D.expiresAt-D.issuedAt!==86400)return semantic();
 let prev="",creatorCount=0;const points=new Set();
 for(const m of D.roster){
  const k=m.authorizationKey,raw=decodeCanonical(k.publicKey,32);
  if(!decodeCanonical(m.memberID,16)||m.memberID<=prev||!decodeCanonical(k.keyID,16)||!raw||
     !strictlyValidPublicKey(raw)||points.has(k.publicKey))return semantic();
  if(m.memberID===D.creatorMemberID)creatorCount++;
  prev=m.memberID;points.add(k.publicKey);
 }
 if(creatorCount!==1)return semantic();
 const preimage=encoder.encode("CirclePost/1/roster-commitment\0"+canonical({descriptor:D,formationContextCommitment:full.formationContextCommitment}));
 let R;
 try{R=b64url(new Uint8Array(await crypto.subtle.digest("SHA-256",preimage)));}catch{return unavailable();}
 if(R!==full.rosterCommitment)return semantic();
 return Object.freeze({kind:"validated-descriptor",descriptor:freezeTree(D),
  descriptorJCS:encoder.encode(canonical(D)),fullJCS:encoder.encode(canonical(full)),
  formationContextCommitment:full.formationContextCommitment,rosterCommitment:R});
}
// Reconstitute the original flattened body solely from canonical persisted
// D and separate C/R. The store pins the exact resulting bytes and validates
// scoped roster facts again at both native cuts. Corruption is not a normal
// malformed-client denial: callers must quarantine instead.
export async function validateStoredFormation(descriptorJCS,C,R){
 const D=parseShape(descriptorJCS,false);
 if(!D)return invalid();
 return validateProvisionBody(encoder.encode(canonical({...D,formationContextCommitment:C,rosterCommitment:R})));
}
// First-provision temporal/role preparation, not proof/namespace admission.
// Only call with independently cryptographically verified scope and time
// sampled by a qualified adapter; C03.4 must enforce this and recheck in
// the authoritative combined first-provision cut. No reservation occurs here.
// The verified scope is the formation route scope {origin,formationID,...};
// a CircleID scope is never a provision scope (the Provider assigns it).
export function firstProvisionFacts(validated,scope,now){
 if(validated?.kind!=="validated-descriptor")return invalid();
 if(!isTime(now))return unavailable();
 const D=validated.descriptor;
 const creator=D.roster.find(m=>m.memberID===D.creatorMemberID);
 if(scope?.origin!==D.deliveryOrigin||Object.hasOwn(scope,"circleID")||scope.formationID!==D.formationID||
    scope.memberID!==D.creatorMemberID||scope.keyID!==creator.authorizationKey.keyID)
  return denied(401,"authentication_failed");
 if(D.issuedAt>now)return semantic();
 if(now>=D.expiresAt)return denied(410,"formation_expired");
 if(D.expiresAt>MAX_UTC_SECOND-601)return unavailable();
 return Object.freeze({kind:"local-provision-facts",authority:"NONE",formationID:D.formationID,
  creatorMemberID:D.creatorMemberID,issuedAt:D.issuedAt,expiresAt:D.expiresAt});
}

// Resolve only the candidate creator public key from bounded strict JSON.
// This deliberately does NOT accept the descriptor or infer non-reservation.
// Caller must first establish authoritative namespace eligibility for this
// exact scope. Full canonical/roster/commitment/time checks follow proof.
export function submittedCreatorCandidate(scope,bytes){
 let v;
 try{v=strictJSON(bytes);}catch{return null;}
 if(!isObject(v)||!Array.isArray(v.roster)||!isObject(scope)||Object.hasOwn(scope,"circleID")||Object.hasOwn(v,"circleID")||v.formationID!==scope.formationID||
   v.deliveryOrigin!==scope.origin||v.creatorMemberID!==scope.memberID)return null;
 const matches=v.roster.filter(m=>isObject(m)&&m.memberID===scope.memberID);
 if(matches.length!==1)return null;
 const k=matches[0].authorizationKey;
 if(!isObject(k)||k.algorithm!=="ed25519"||k.keyID!==scope.keyID)return null;
 const key=decodeCanonical(k.publicKey,32);
 return key?{...scope,algorithm:"ed25519",publicKey:key}:null;
}
