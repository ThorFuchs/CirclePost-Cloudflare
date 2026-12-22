// Internal trusted adapter contract; flags alone do not qualify a real TLS edge.
export interface RawIngress {
  method:string; rawTarget:string; externalOrigin:string;
  rawTargetPreserved:true; occurrencesPreserved:true; authorityAgrees:true;
  framingQualified:true; contentIsExact:true;
  httpVersion:"1.1"|"2"|"3"; authority:string;
  headerOccurrences:readonly (readonly [string,string])[];
  body:ReadableStream<Uint8Array>|null;
}
/** Formation routes use {formationID}, all other routes {circleID}. */
export type Scope={origin:string;circleID:string;memberID:string;keyID:string}|{origin:string;formationID:string;memberID:string;keyID:string};
export type VerificationResult=Readonly<{kind:"verified-request";token:object}>|Readonly<{kind:"denied";status:number;code:string;headers:Readonly<Record<string,string>>}>;
export function verifyExistingRequest(raw:RawIngress,pinnedOrigin:string,resolveExistingKey:(scope:Scope)=>Promise<(Scope&{algorithm:"ed25519";publicKey:Uint8Array})|null>|(Scope&{algorithm:"ed25519";publicKey:Uint8Array})|null):Promise<VerificationResult>;
export function strictlyValidPublicKey(bytes:Uint8Array):boolean;
export function repeatsContentType(values:readonly string[]|undefined):boolean;
export function framing(headers:ReadonlyMap<string,readonly string[]>,cap:number):Readonly<{kind:"framing";length:number|null}>|Readonly<{kind:"denied";status:number;code:string}>;
export function classifyRawTarget(method:string,target:string):unknown;
export function takeVerifiedRequest(token:object):unknown;
/** Internal initial candidate verification only; caller owns namespace eligibility. */
export function verifyInitialProvisionCandidate(raw:RawIngress,pinnedOrigin:string,resolveCreatorCandidate:(scope:Scope,body:Uint8Array)=>Promise<(Scope&{algorithm:"ed25519";publicKey:Uint8Array})|null>|(Scope&{algorithm:"ed25519";publicKey:Uint8Array})|null):Promise<VerificationResult>;

/** No proof or authority; consumes the input stream. Use independently owned bytes for actual verification. */
export function preflightRawRequest(raw:RawIngress,pinnedOrigin:string):Promise<unknown>;
