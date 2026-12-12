/**
 * CP-CL-001 policy component; not wired into the fail-closed Worker.
 * Input proof is already cryptographically verified, fresh and nonce-consumed.
 * Call against the current serialized state/snapshot, never cached authorization.
 * This module grants no HTTP/DB access by itself.
 */
import { closedAccessDeadline, MAX_UTC_SECOND, MAX_SEQUENCE } from "./retention-policy.ts";

export type CircleState = "pending" | "active" | "closed";
export type FormationOutcome = "pending" | "activated" | "aborted" | "expired";
export type KeyState = "pending" | "active" | "retired" | "revoked" | "expired";
export type MemberState = "pending" | "active" | "departed";
export type ClosureOperation = "head" | "fetch" | "leave" | "other";

export interface LeaveReceipt {
  circleID: string;
  memberID: string;
  state: "closed";
  closedAt: number;
  finalHead: string;
  departedAt: number;
  receiptExpiresAt: number;
}
export interface ClosureScope {
  circleID: string;
  state: CircleState;
  formationOutcome: FormationOutcome;
  memberID: string;
  memberState: MemberState;
  currentKeyID: string | null;
  closedAt?: number;
  receipt?: { authorizingKeyID: string; value: LeaveReceipt };
}
export interface VerifiedProof {
  circleID: string;
  memberID: string;
  keyID: string;
  keyState: KeyState;
}
export type Decision =
  | { kind: "defer" } // pre-closure operations belong to their own policy, not an authorization
  | { kind: "read" }
  | { kind: "depart" }
  | { kind: "receipt"; value: LeaveReceipt }
  | { kind: "deny"; status: 403 | 404 | 410 | 503; code: string };

export const LEAVE_RECEIPT_SECONDS = 86400;
const deny = (status: 403 | 404 | 410 | 503, code: string): Decision => ({kind:"deny",status,code});
const missing = () => deny(404,"circlepost.resource_not_found");
const inactive = () => deny(403,"circlepost.authorization_key_inactive");

export function validBodylessLeaveShape(request: Request, circleID: string): boolean {
  const url = new URL(request.url);
  return request.method === "POST" && url.pathname === "/v1/circles/" + circleID + "/leave" &&
    !request.url.includes("?") && request.body === null &&
    !["content-type","content-digest","content-encoding"].some(h => request.headers.has(h));
}

export function decideClosure(scope: ClosureScope, proof: VerifiedProof, op: ClosureOperation, now: number, retentionSeconds?:number): Decision {
  if (proof.circleID!==scope.circleID || proof.memberID!==scope.memberID) return missing();
  if (!Number.isSafeInteger(now) || now<0 || now>MAX_UTC_SECOND) return deny(503,"circlepost.delivery_service_unavailable");
  const current = scope.memberState==="active" && proof.keyState==="active" && scope.currentKeyID===proof.keyID;
  if (scope.state==="pending" || scope.formationOutcome!=="activated") {
    return op==="leave" ? inactive() : {kind:"defer"};
  }
  if (scope.state==="active") {
    if (op!=="leave") return {kind:"defer"};
    if(!current)return inactive();
    try{closedAccessDeadline(now,retentionSeconds);}catch{return deny(503,"circlepost.delivery_service_unavailable");}
    return {kind:"depart"};
  }
  let cutoff: number;
  try { cutoff=closedAccessDeadline(scope.closedAt ?? -1,retentionSeconds); }
  catch { return deny(503,"circlepost.delivery_service_unavailable"); }
  if (now < (scope.closedAt ?? -1)) return deny(503,"circlepost.delivery_service_unavailable");
  if (scope.memberState==="departed") {
    const receipt=scope.receipt;
    if (op==="leave" && proof.keyState==="revoked" && receipt && proof.keyID===receipt.authorizingKeyID &&
        receipt.value.circleID===scope.circleID && receipt.value.memberID===scope.memberID &&
        receipt.value.closedAt===scope.closedAt && receipt.value.departedAt<cutoff) {
      if (now<receipt.value.departedAt) return deny(503,"circlepost.delivery_service_unavailable");
      if (now<receipt.value.receiptExpiresAt) return {kind:"receipt",value:{...receipt.value}};
    }
    return missing();
  }
  if (now>=cutoff) return missing();
  if (!current) return inactive();
  if (op==="head" || op==="fetch") return {kind:"read"};
  if (op==="leave") return now+LEAVE_RECEIPT_SECONDS<=MAX_UTC_SECOND?{kind:"depart"}:deny(503,"circlepost.delivery_service_unavailable");
  return deny(410,"circlepost.circle_closed");
}

export function createLeaveReceipt(circleID: string, memberID: string, closedAt: number, finalHead: string, departedAt: number): LeaveReceipt {
  const receiptExpiresAt=departedAt+LEAVE_RECEIPT_SECONDS;
  if (![closedAt,departedAt,receiptExpiresAt].every(t=>Number.isSafeInteger(t)&&t>=0&&t<=MAX_UTC_SECOND) || departedAt<closedAt ||
      typeof finalHead!=="string" || finalHead.length>20 || !/^(0|[1-9][0-9]*)$/.test(finalHead) || finalHead!==finalHead.trim() || BigInt(finalHead)>MAX_SEQUENCE) throw new Error("invalid closure facts");
  return {circleID,memberID,state:"closed",closedAt,finalHead,departedAt,receiptExpiresAt};
}
