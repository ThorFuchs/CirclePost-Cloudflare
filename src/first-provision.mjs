// Internal first-provision proof preparation shared by namespace and the
// private reserved Circle bootstrap. No storage or authority in this module.
import {verifyInitialProvisionCandidate,takeVerifiedRequest} from "./http-auth.mjs";
import {validateProvisionBody,firstProvisionFacts,submittedCreatorCandidate} from "./formation-descriptor.mjs";
import {MAX_UTC_SECOND} from "./service-offer.mjs";
const denied=(status,code)=>Object.freeze({kind:"denied",status,code:"circlepost."+code});
export const firstUnavailable=()=>denied(503,"delivery_service_unavailable");
export const firstUnauthorized=()=>denied(401,"authentication_failed");
export function validFirstProofTime(p,now){
 return Number.isSafeInteger(now)&&now>=0&&now<=MAX_UTC_SECOND&&
  Number.isSafeInteger(p.createdAt)&&Number.isSafeInteger(p.expiresAt)&&p.createdAt>=0&&p.expiresAt<=MAX_UTC_SECOND&&
  p.createdAt<=now+60&&p.createdAt>=now-300&&p.expiresAt>now&&p.expiresAt>p.createdAt&&
  p.expiresAt-p.createdAt<=300&&p.expiresAt-now<=300;
}
// Copy the exact adapter facts before any asynchronous boundary. Never derive
// these from WHATWG Request or user-asserted headers in a public adapter.
// The bounded verifier owns the streamed body after consumption.
function snapshotRaw(raw){
 if(!raw||typeof raw!=="object")return null;
 const {method,rawTarget,externalOrigin,rawTargetPreserved,occurrencesPreserved,authorityAgrees,framingQualified,contentIsExact,httpVersion,authority,headerOccurrences,body}=raw;
 // Bounded copy: do not make a second unbounded header array.
 if(!Array.isArray(headerOccurrences))return null;
 let size=0;const headers=[];
 for(const h of headerOccurrences){
  if(!Array.isArray(h)||h.length!==2||typeof h[0]!=="string"||typeof h[1]!=="string")return null;
  size+=h[0].length+h[1].length;if(size>16384||headers.length>=16384)return denied(431,"invalid_request");
  headers.push(Object.freeze([h[0],h[1]]));
 }
 return {method,rawTarget,externalOrigin,rawTargetPreserved,occurrencesPreserved,authorityAgrees,framingQualified,contentIsExact,httpVersion,authority,headerOccurrences:Object.freeze(headers),body};
}
export function rawFromOwnedEnvelope(envelope){
 const bytes=new Uint8Array(envelope.bodyBytes);
 const {bodyBytes,...facts}=envelope;
 return {...facts,body:new ReadableStream({start(c){c.enqueue(bytes);c.close();}})};
}
export async function prepareFirstProvision(raw,offer,allowCandidate,sampleQualifiedNow){
 const captured=snapshotRaw(raw);
 if(captured?.kind==="denied")return captured;
 if(!captured)return denied(400,"invalid_request");
 const verified=await verifyInitialProvisionCandidate(captured,offer.origin,(scope,bytes)=>{
  // No body-key lookup for a previously reserved ID. This callback is
  // owned by the qualified namespace/its private reservation recipient.
  if(!allowCandidate(scope))return null;
  return submittedCreatorCandidate(scope,bytes);
 });
 if(verified.kind!=="verified-request")return verified;
 const proof=takeVerifiedRequest(verified.token);
 if(!proof||proof.verificationMode!=="initial-candidate")return firstUnavailable();
 const now=sampleQualifiedNow();if(now===null)return firstUnavailable();
 if(!validFirstProofTime(proof,now))return denied(401,"signature_expired");
 const validated=await validateProvisionBody(proof.body);
 if(validated.kind!=="validated-descriptor")return validated;
 const later=sampleQualifiedNow();if(later===null)return firstUnavailable();
 if(!validFirstProofTime(proof,later))return denied(401,"signature_expired");
 const facts=firstProvisionFacts(validated,proof.scope,later);
 if(facts.kind!=="local-provision-facts")return facts;
 const creator=submittedCreatorCandidate(proof.scope,proof.body);
 if(!creator||!creator.publicKey.every((b,i)=>b===proof.publicKey[i]))return firstUnauthorized();
 const {body,...originalFacts}=captured;
 return {kind:"prepared-first-proof",proof,validated,ownedEnvelope:Object.freeze({...originalFacts,bodyBytes:new Uint8Array(proof.body)})};
}
// Recheck time/descriptor scope at the actual native cut. The validated
// descriptor and proof are private owned values, not caller-provided flags.
export function checkPreparedFirst(prepared,now){
 if(!prepared||prepared.kind!=="prepared-first-proof"||now===null)return firstUnavailable();
 if(!validFirstProofTime(prepared.proof,now))return denied(401,"signature_expired");
 return firstProvisionFacts(prepared.validated,prepared.proof.scope,now);
}
