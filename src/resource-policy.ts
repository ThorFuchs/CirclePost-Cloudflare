/**
 * CP-RL-001 pure resource policy. No HTTP, storage or auth is wired here.
 * Caller supplies current serialized state, trusted time and eligible proof.
 */
import { checkedSecond, deadline, RETENTION_SECONDS, configuredRetention } from "./retention-policy.ts";
export const LIMITS = Object.freeze({
  "maxMembers": 8,
  "maxMessageBytes": 65536,
  "maxControlBodyBytes": 16384,
  "maxRequestTargetBytes": 4096,
  "maxRequestHeaderBytes": 16384,
  "maxPageSize": 100,
  "maxPagePayloadBytes": 524288,
  "maxRetainedMessages": 10000,
  "maxRetainedPayloadBytes": 16777216,
  "dataRequestsPerMemberPerMinute": 60,
  "controlRequestsPerMemberPerMinute": 12,
  "newAppendsPerMemberPerDay": 120,
  "maxLifetimeKeysPerMember": 64,
  "maxPushSubscriptionsPerMember": 1,
  "maxPushTokenBytes": 4096,
  "pendingFormationSeconds": 86400,
  "minimumRetentionSeconds": 7776000
});
// Default limits describe one regression offer. Callers of the candidate
// model supply the selected, stable deployment offer explicitly.
type Offer = {[K in keyof typeof LIMITS]:number};
const VARIABLE = new Set(["maxRetainedMessages","maxRetainedPayloadBytes","dataRequestsPerMemberPerMinute","controlRequestsPerMemberPerMinute","newAppendsPerMemberPerDay","minimumRetentionSeconds"]);
export function validateOffer(offer:Offer):Offer {
 if(!offer||Object.keys(offer).length!==Object.keys(LIMITS).length)throw Error("offer fields");
 for(const k of Object.keys(LIMITS) as (keyof Offer)[]){
  if(!Object.hasOwn(offer,k)||!Number.isSafeInteger(offer[k])||offer[k]<1||(!VARIABLE.has(k)&&offer[k]!==LIMITS[k]))throw Error("offer bound");
 }
 configuredRetention(offer.minimumRetentionSeconds);
 if(offer.maxRetainedPayloadBytes<offer.maxMessageBytes||
   48n*(BigInt(offer.dataRequestsPerMemberPerMinute)+BigInt(offer.controlRequestsPerMemberPerMinute))>BigInt(Number.MAX_SAFE_INTEGER)||
   8n*BigInt(offer.newAppendsPerMemberPerDay)>BigInt(Number.MAX_SAFE_INTEGER))throw Error("offer derived bound");
 return offer;
}
export function liveNonceBound(offer:Offer):number {validateOffer(offer);return Number(48n*(BigInt(offer.dataRequestsPerMemberPerMinute)+BigInt(offer.controlRequestsPerMemberPerMinute)));}
export const MAX_LIVE_NONCES = liveNonceBound(LIMITS);
export type Lane = "data" | "control";
export type RateDecision = {kind:"admit";minute:number;data:number;control:number} | {kind:"deny";status:401|429;code:string;retryAfter?:number};
export interface MinuteUsage {minute:number;data:number;control:number}
export interface DayUsage {day:number;appends:number}
export interface RetainedUsageRow {bytes:number;storedAt:number}
function count(n:number,max:number):number {
  if(!Number.isSafeInteger(n)||n<0||n>max)throw new Error("invalid quota counter");
  return n;
}
export function bodyDecision(bytes:number,append:boolean) {
  count(bytes,Number.MAX_SAFE_INTEGER);
  if(append&&bytes===0)return {status:400,code:"circlepost.invalid_request"};
  if(bytes>(append?LIMITS.maxMessageBytes:LIMITS.maxControlBodyBytes))return {status:413,code:"circlepost.payload_too_large"};
  return {status:200};
}
export function ingressDecision(targetBytes:number,headerBytes:number){
  count(targetBytes,Number.MAX_SAFE_INTEGER);count(headerBytes,Number.MAX_SAFE_INTEGER);
  if(targetBytes>LIMITS.maxRequestTargetBytes)return 414;
  if(headerBytes>LIMITS.maxRequestHeaderBytes)return 431;
  return 200;
}
export function rosterDecision(size:number) {
  return Number.isSafeInteger(size)&&size>=2&&size<=LIMITS.maxMembers?200:422;
}
export function pageLimit(raw?:string):number {
  if(raw===undefined)return LIMITS.maxPageSize;
  if(!/^[1-9][0-9]*$/.test(raw)||raw.length>LIMITS.maxRequestTargetBytes||raw.trim()!==raw)throw new Error("invalid limit");
  return raw.length>3?LIMITS.maxPageSize:Math.min(Number(raw),LIMITS.maxPageSize);
}
export function pagePrefix(payloadLengths:readonly number[],rawLimit?:string,offer:Offer=LIMITS) {
  validateOffer(offer);
  if(payloadLengths.length>offer.maxRetainedMessages)throw new Error("invalid suffix");
  const limit=pageLimit(rawLimit);
  let rows=0,bytes=0;
  for(const size of payloadLengths){
    if(count(size,LIMITS.maxMessageBytes)===0)throw new Error("empty retained message");
    if(rows>=limit||bytes+size>LIMITS.maxPagePayloadBytes)break;
    rows++;bytes+=size;
  }
  return {rows,bytes,hasMore:rows<payloadLengths.length};
}
export function proofAdmission(now:number,previous:MinuteUsage|undefined,lane:Lane,nonceAlreadyAccepted:boolean,offer:Offer=LIMITS):RateDecision {
  validateOffer(offer);if(lane!=="data"&&lane!=="control")throw Error("invalid lane");
  const minute=Math.floor(checkedSecond(now)/60);
  if(previous){
    count(previous.minute,minute);count(previous.data,offer.dataRequestsPerMemberPerMinute);count(previous.control,offer.controlRequestsPerMemberPerMinute);
  }
  if(nonceAlreadyAccepted)return {kind:"deny",status:401,code:"circlepost.nonce_replayed"};
  const current=previous?.minute===minute?previous:{minute,data:0,control:0};
  const ceiling=lane==="data"?offer.dataRequestsPerMemberPerMinute:offer.controlRequestsPerMemberPerMinute;
  if(current[lane]>=ceiling)return {kind:"deny",status:429,code:"circlepost.rate_limited",retryAfter:60-now%60};
  return {kind:"admit",minute,data:current.data+(lane==="data"?1:0),control:current.control+(lane==="control"?1:0)};
}
/** Only call for genuinely new, valid IDs after trusted prefix expiry.
 * Full retained-suffix scan is a bounded design witness, not a production I/O strategy.
 */
export function newAppendAdmission(now:number,previous:DayUsage|undefined,rows:readonly RetainedUsageRow[],payloadBytes:number,offer:Offer=LIMITS) {
  validateOffer(offer);
  checkedSecond(now);
  if(bodyDecision(payloadBytes,true).status!==200)throw new Error("invalid new payload");
  const day=Math.floor(now/86400);
  if(previous){count(previous.day,day);count(previous.appends,offer.newAppendsPerMemberPerDay);}
  const used=previous?.day===day?previous.appends:0;
  const dailyDelay=used===offer.newAppendsPerMemberPerDay?86400-now%86400:0;
  count(rows.length,offer.maxRetainedMessages);
  let retainedBytes=0n,last=-1;
  for(const row of rows){
    if(count(row.bytes,LIMITS.maxMessageBytes)===0)throw new Error("empty retained message");
    checkedSecond(row.storedAt);
    if(row.storedAt<last||row.storedAt>now||deadline(row.storedAt,offer.minimumRetentionSeconds)<=now)throw new Error("invalid or unpurged suffix");
    retainedBytes+=BigInt(row.bytes);last=row.storedAt;
  }
  if(retainedBytes>BigInt(offer.maxRetainedPayloadBytes))throw Error("invalid retained bytes");
  let freedBytes=0n,freedRows=0,storageDelay=0;
  while(rows.length-freedRows+1>offer.maxRetainedMessages||retainedBytes-freedBytes+BigInt(payloadBytes)>BigInt(offer.maxRetainedPayloadBytes)){
    const row=rows[freedRows++];
    freedBytes+=BigInt(row.bytes);storageDelay=deadline(row.storedAt,offer.minimumRetentionSeconds)-now;
  }
  if(storageDelay||dailyDelay)return {kind:"deny",status:429,code:storageDelay?"circlepost.circle_capacity":"circlepost.rate_limited",retryAfter:Math.max(storageDelay,dailyDelay)};
  return {kind:"admit",day,appends:used+1,retainedMessages:rows.length+1,retainedPayloadBytes:Number(retainedBytes+BigInt(payloadBytes))};
}
export function keyBudget(existingRecords:number,genuinelyNew:boolean){
  count(existingRecords,LIMITS.maxLifetimeKeysPerMember);
  return genuinelyNew&&existingRecords===LIMITS.maxLifetimeKeysPerMember?{status:409,code:"circlepost.key_budget_exhausted"}:{status:200};
}
export function pushBudget(existingID:string|undefined,newID:string,token:string){
  const bytes=new TextEncoder().encode(token).length;
  if(bytes===0||/[\u0000-\u001f\u007f]/.test(token)||new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(new TextEncoder().encode(token))!==token)return {status:400,code:"circlepost.invalid_request"};
  if(bytes>LIMITS.maxPushTokenBytes)return {status:413,code:"circlepost.payload_too_large"};
  if(existingID!==undefined&&existingID!==newID)return {status:409,code:"circlepost.push_subscription_limit"};
  return {status:200};
}
// RL-001 §6: the only namespace ceiling is maxLiveCircles.
// identity is the FormationID's current-record fact: "existing" while any
// record of that formation exists (exact authorized retry/conflict path),
// otherwise "new". A retired formation has no record and is "new" again; the
// Provider then generates a fresh CircleID. No tombstone, no lifetime ledger.
export interface NamespaceCeilings {maxLiveCircles:number}
export function namespaceAdmission(ceilings:NamespaceCeilings,live:number,identity:"new"|"existing",admissionAvailable:boolean){
  if(!ceilings||Object.keys(ceilings).length!==1||!Object.hasOwn(ceilings,"maxLiveCircles"))throw new Error("invalid namespace ceilings");
  const l=count(ceilings.maxLiveCircles,Number.MAX_SAFE_INTEGER);
  if(l<1)throw new Error("invalid namespace ceilings");
  count(live,l);
  if(identity==="existing")return {kind:"existing"}; // caller checks authorized exact retry and reservation
  if(identity!=="new")throw new Error("invalid namespace identity");
  if(live===l||!admissionAvailable)return {kind:"deny",status:503,code:"circlepost.delivery_service_unavailable"};
  return {kind:"reserve",live:live+1};
}
