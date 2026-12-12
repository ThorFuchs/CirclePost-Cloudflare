export type ServiceOffer = Readonly<{
  origin: string;
  retentionSeconds: number;
  maxRetainedMessages: number;
  maxRetainedPayloadBytes: number;
  dataRequestsPerMemberPerMinute: number;
  controlRequestsPerMemberPerMinute: number;
  newAppendsPerMemberPerDay: number;
  maxLiveCircles: number;
}>;
export const MAX_UTC_SECOND: number;
export const OFFER_FIELDS: readonly (keyof ServiceOffer)[];
export const OFFER_COLUMNS: readonly string[];
export const SELECT_CIRCLE_OFFER: string;
export function validateServiceOffer(input:unknown):ServiceOffer;
export function derivedOfferBounds(input:unknown):Readonly<{liveNonces:number;newAppendsPerCirclePerDay:number}>;
export function offerBindings(input:unknown):readonly (string|number)[];
export function requirePinnedOffer(expected:unknown,rows:readonly unknown[]):ServiceOffer;
export function retentionDeadline(storedAt:number,input:unknown):number;
