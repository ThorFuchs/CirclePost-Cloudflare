import type {ServiceOffer} from "./service-offer.mjs";
export const STORAGE_BATCH_ROWS: number;
export const STORAGE_QUERIES: Readonly<Record<"sameLength"|"longer"|"capacityPrefix"|"expiredMessage"|"expiredNonce"|"pruneNonce",string>>;
export interface ClockSample {
  now: number;
  trustworthy: boolean;
  executionQualified: boolean;
}
import type {RawIngress,VerificationResult} from "./http-auth.mjs";
export type ProofAdmission =
  | { kind: "admitted"; grant: object }
  | { kind: "denied"; status: number; code: string; retryAfter?: number };
export class DeliveryStore {
  constructor(storage: DurableObjectStorage, clock?: () => ClockSample, scope?: Readonly<{circleID:string;formationID?:string;offer:ServiceOffer}>);
  /** circleID is the Provider-assigned CircleID; formationID is required for the reserved bootstrap. */
  initialize(): Promise<void>;
  openExisting(): Promise<void>;
  /** Private reservation-delivery binding only, never public dispatch. */
  commitReservedFirstProvision(ownedEnvelope: object): Promise<Record<string,unknown>>;
  /** Private qualified maintenance for a committed namespace record only. */
  retireCommittedCircle(): Promise<Record<string,unknown>>;
  revokeExecution(): void;
  readonly revoked: boolean;
  /** One bounded restart-audit cut; no authority. */
  reconcileStep(): {kind:"reconciled"|"reconciling"} | {kind:"denied";status:number;code:string};
  verifyRequest(raw: RawIngress): Promise<VerificationResult>;
  admitVerifiedRequest(token: object): Promise<ProofAdmission>;
  execute(grant: object): Promise<Response>;
  handleExistingRequest(raw: RawIngress): Promise<Response>;
}
