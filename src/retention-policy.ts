/**
 * CP-RT-001 pure policy/design component. Caller must supply trusted time
 * and current serialized DB facts. Not wired to the fail-closed Worker.
 * Full-suffix validation here is a witness, not a production scan strategy.
 */
// Default is the retained 90-day test offer, not a normative fixed value.
export const RETENTION_SECONDS = 7776000;
export function configuredRetention(value:number):number {
 if(!Number.isSafeInteger(value)||value<=86460||value>7776000)throw Error("invalid retention offer");
 return value;
}
export const MAX_UTC_SECOND = 253402300799;
export const MAX_SEQUENCE = 18446744073709551614n;
export const MAX_FLOOR_CURSOR = MAX_SEQUENCE+1n;
export const FIRST_ADMISSION_SECONDS = 86400;
export const FUTURE_ISSUED_SECONDS = 60;
export const MESSAGE_ID_PATTERN = /^m1\.(0|[1-9][0-9]{0,11})\.([A-Za-z0-9_-]{21}[AQgw])$/;
const sequence = /^(0|[1-9][0-9]*)$/;
export function checkedSecond(value:number):number {
  if (!Number.isSafeInteger(value)||value<0||value>MAX_UTC_SECOND) throw new Error("invalid UTC second");
  return value;
}
export function deadline(start:number,seconds:number):number {
  return checkedSecond(checkedSecond(start)+checkedSecond(seconds));
}
export function trustedSecond(now:number,last:number,trustworthy:boolean):number {
  if (!trustworthy||checkedSecond(now)<checkedSecond(last)) throw new Error("untrusted or regressed clock");
  return now;
}
export function closedAccessDeadline(closedAt:number,R=RETENTION_SECONDS):number { return deadline(closedAt,configuredRetention(R)); }
export function parseMessageID(id:string):number {
  const match=MESSAGE_ID_PATTERN.exec(id);
  if (!match||match[0]!==id) throw new Error("invalid MessageID");
  const issued=checkedSecond(Number(match[1]));
  deadline(issued,FIRST_ADMISSION_SECONDS);
  return issued;
}
export type AppendIDDecision = {kind:"admit"|"retry"} | {kind:"deny";status:400|409|410;code:string};
/** Called only after authorization, active-state gate, trusted time and expiry.
 * retainedPayload is undefined for an absent retained record, never stale data.
 */
export function decideAppendID(id:string,now:number,body:Uint8Array,retainedPayload?:Uint8Array):AppendIDDecision {
  checkedSecond(now);
  let issued:number;
  try { issued=parseMessageID(id); } catch { return {kind:"deny",status:400,code:"circlepost.invalid_request"}; }
  if (retainedPayload!==undefined) {
    return retainedPayload.length===body.length&&retainedPayload.every((v,i)=>v===body[i])
      ? {kind:"retry"} : {kind:"deny",status:409,code:"circlepost.message_id_conflict"};
  }
  if (issued>now+FUTURE_ISSUED_SECONDS) return {kind:"deny",status:400,code:"circlepost.invalid_request"};
  if (now>=deadline(issued,FIRST_ADMISSION_SECONDS)) return {kind:"deny",status:410,code:"circlepost.message_id_expired"};
  return {kind:"admit"};
}
function seq(value:string):bigint {
  if (typeof value!=="string"||value.length>20||!sequence.test(value)||sequence.exec(value)?.[0]!==value||BigInt(value)>MAX_FLOOR_CURSOR) throw new Error("invalid sequence");
  return BigInt(value);
}
export interface RetainedRow {sequence:string;storedAt:number}
export function planRetention(head:string,floor:string,rows:readonly RetainedRow[],now:number,last:number,trustworthy:boolean,R=RETENTION_SECONDS) {
  configuredRetention(R);trustedSecond(now,last,trustworthy);
  const h=seq(head), f=seq(floor);
  if(h>MAX_SEQUENCE||f<1n||f>h+1n||BigInt(rows.length)!==h-f+1n) throw new Error("incoherent retained suffix");
  let next=f, previous=-1, newFloor=f;
  const expired:string[]=[];
  for(const row of rows){
    if(seq(row.sequence)!==next++) throw new Error("noncontiguous retained suffix");
    const stored=checkedSecond(row.storedAt);
    if(stored<previous||stored>now) throw new Error("invalid accepted timestamp order");
    previous=stored;
    if(now>=deadline(stored,R)){expired.push(row.sequence);newFloor=next;}
  }
  return {head,retentionFloor:newFloor.toString(),expiredSequences:expired,lastRetentionSecond:now};
}
export function cursorDecision(after:string,head:string,floor:string) {
  const a=seq(after),h=seq(head),f=seq(floor);
  if(h>MAX_SEQUENCE||f<1n||f>h+1n)throw new Error("incoherent floor");
  if(a>h)return {status:400,code:"circlepost.cursor_ahead"};
  if(a+1n<f)return {status:410,code:"circlepost.cursor_expired",requestedCursor:after,retentionFloor:floor,head};
  return {status:200};
}
/** Receipt deadlines strict; nonce and formation proof windows retained through
 * expiry. No new proofs may begin after ordinary access retirement except
 * already earned receipt retries, whose accepted nonces extend cleanup only.
 */
export function canRetireClosed(now:number,ordinaryCutoff:number,hasPayloads:boolean,receiptDeadlines:readonly number[],nonceExpiries:readonly number[],formationProofThrough?:number):boolean {
  checkedSecond(now);checkedSecond(ordinaryCutoff);
  receiptDeadlines.forEach(checkedSecond);nonceExpiries.forEach(checkedSecond);
  if(formationProofThrough!==undefined)checkedSecond(formationProofThrough);
  return !hasPayloads&&now>=ordinaryCutoff&&receiptDeadlines.every(x=>now>=x)&&nonceExpiries.every(x=>now>x)&&(formationProofThrough===undefined||now>formationProofThrough);
}
