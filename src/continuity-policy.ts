/**
 * AC-03 design component. Caller has authenticated and admitted proof, then
 * rechecked state/time/fence and applied logical prefix expiry in the actual
 * serialized transaction. No MLS parsing, crypto validation or DB access.
 * The decision to admit is not a commit or authorization.
 */
import {decideAppendID, trustedSecond, deadline, RETENTION_SECONDS, configuredRetention, MAX_SEQUENCE, MAX_UTC_SECOND} from "./retention-policy.ts";
import {LIMITS} from "./resource-policy.ts";
const canonical=(s:string)=>typeof s==="string"&&s.length<=20&&/^(0|[1-9][0-9]*)$/.test(s)&&s===s.trim()&&BigInt(s)<=MAX_SEQUENCE;
const deny=(status:number,code:string)=>({kind:"deny" as const,status,code:"circlepost."+code});
export function conditionalAppend({state,head,atHead,id,body,now,last,clockTrusted,retained,retentionSeconds=RETENTION_SECONDS}:{
 state:string;head:string;atHead:string;id:string;body:Uint8Array;now:number;last:number;clockTrusted:boolean;
 retained?:{sequence:string;payload:Uint8Array};retentionSeconds?:number;
}){
 if(!canonical(atHead))return deny(400,"invalid_request");
 try{
  trustedSecond(now,last,clockTrusted);
  if(!canonical(head))return deny(503,"delivery_service_unavailable");
  if(state==="closed")return deny(410,"circle_closed");
  if(state!=="active")return deny(403,"member_not_authorized");
  if(!body.length)return deny(400,"invalid_request");
  if(body.length>LIMITS.maxMessageBytes)return deny(413,"payload_too_large");
  const h=BigInt(head),a=BigInt(atHead);
  if(retained&&(!canonical(retained.sequence)||BigInt(retained.sequence)<1n||BigInt(retained.sequence)>h))return deny(503,"delivery_service_unavailable");
  const result=decideAppendID(id,now,body,retained?.payload);
  if(result.kind==="deny")return result;
  if(result.kind==="retry"){
    if(!retained)return deny(503,"delivery_service_unavailable");
    return a===BigInt(retained.sequence)-1n?{kind:"retry" as const,sequence:retained.sequence}:deny(409,"message_id_conflict");
  }
  if(a<h)return deny(409,"head_changed");
  if(a>h)return deny(400,"invalid_request");
  if(h===MAX_SEQUENCE)return deny(503,"delivery_service_unavailable");
  deadline(now,configuredRetention(retentionSeconds));
  return {kind:"admit" as const,sequence:String(a+1n)};
 }catch{return deny(503,"delivery_service_unavailable");}
}
export interface KeyRecord {memberID:string;keyID:string;publicKey:string;state:"pending"|"active"|"retired"|"expired"|"revoked"}
export interface PendingRotation {memberID:string;oldKeyID:string;newKeyID:string;expiresAt:number}
const canonicalKey=(s:string)=>typeof s==="string"&&s.length===43&&/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(s);
const canonicalID=(s:string)=>typeof s==="string"&&s.length===22&&/^[A-Za-z0-9_-]{21}[AQgw]$/.test(s);
/** Lifetime public-key uniqueness uses *canonical validated bytes* across
 * one Circle. pointValid is a placeholder for qualified strict crypto
 * library validation, never a caller-controlled wire field. */
export function rotationRegistration({state,memberID,oldKeyID,newKeyID,publicKey,pointValid,records,pending,now}:{
 state:string;memberID:string;oldKeyID:string;newKeyID:string;publicKey:string;pointValid:boolean;records:readonly KeyRecord[];
 pending?:PendingRotation;now:number;
}){
 if(state==="closed")return deny(410,"circle_closed");
 if(state!=="active")return deny(403,"member_not_authorized");
 if(!Number.isSafeInteger(now)||now<0||now>MAX_UTC_SECOND-3600||records.length>LIMITS.maxMembers*LIMITS.maxLifetimeKeysPerMember)return deny(503,"delivery_service_unavailable");
 if(records.some(x=>!canonicalKey(x.publicKey)||!canonicalID(x.keyID)||!canonicalID(x.memberID))||
    new Set(records.map(x=>x.publicKey)).size!==records.length||
    new Set(records.map(x=>x.memberID+":"+x.keyID)).size!==records.length)return deny(503,"delivery_service_unavailable");
 const byMember=new Map<string,number>();
 for(const record of records)byMember.set(record.memberID,(byMember.get(record.memberID)??0)+1);
 if(byMember.size>LIMITS.maxMembers||[...byMember.values()].some(n=>n>LIMITS.maxLifetimeKeysPerMember))return deny(503,"delivery_service_unavailable");
 const own=records.filter(x=>x.memberID===memberID);
 const active=own.filter(x=>x.state==="active");
 if(active.length!==1||active[0].keyID!==oldKeyID)return deny(403,"authorization_key_inactive");
 if(!canonicalID(newKeyID)||!canonicalKey(publicKey)||pointValid!==true)return deny(422,"semantic_error");
 const prior=own.find(x=>x.keyID===newKeyID);
 if(prior?.state==="pending"&&prior.publicKey===publicKey&&pending?.memberID===memberID&&pending.oldKeyID===oldKeyID&&pending.newKeyID===newKeyID&&now<pending.expiresAt)return {kind:"retry" as const,expiresAt:pending.expiresAt};
 if(prior||records.some(x=>x.publicKey===publicKey))return deny(409,"authorization_key_rotation_conflict");
 if(pending&&now<pending.expiresAt)return deny(409,"authorization_key_rotation_pending");
 if(own.length>=LIMITS.maxLifetimeKeysPerMember)return deny(409,"key_budget_exhausted");
 return {kind:"admit" as const,expiresAt:now+3600};
}
