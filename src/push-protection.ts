/**
 * CP-PT-001 Web Crypto envelope design component. Not wired to the Worker
 * or secret storage. Caller must qualify RNG, trusted scope/config and CAS.
 * No raw token, key bytes or native error is logged or put in a queue.
 */
export const TOKEN_PROTECTION_PROFILE="circlepost-push-token-v1";
export const TOKEN_BYTES=4096, ENVELOPE_BYTES=4159, ROOT_BYTES=32;
export const ROTATION_SECONDS=7776000;
export type Platform="apns"|"fcm";
export type Mode="generic-alert"|"background-wakeup";
export interface PushContext {
  origin:string; circleID:string; memberID:string; subscriptionID:string;
  platform:Platform; mode:Mode; audienceID:string; generation:string;
}
export interface ProtectedToken {keyVersion:number; envelope:Uint8Array}
export interface TokenSnapshot {context:PushContext; protectedToken:ProtectedToken}
export interface RootVersion {version:number; key:CryptoKey}
const te=new TextEncoder();
const td=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
const idPattern=/^[A-Za-z0-9_-]{21}[AQgw]$/;
function id(v:string):boolean{return typeof v==="string"&&v.length===22&&idPattern.test(v);}
function version(v:number):boolean{return Number.isSafeInteger(v)&&v>0;}
function canonicalOrigin(v:string):boolean{
  try {const u=new URL(v);return u.protocol==="https:"&&u.origin===v&&/^[\x21-\x7e]+$/.test(v);}
  catch{return false;}
}
function modeValid(v:Mode):boolean{return v==="generic-alert"||v==="background-wakeup";}
function contextValid(c:PushContext):boolean {
  return canonicalOrigin(c.origin)&&[c.circleID,c.memberID,c.subscriptionID,c.audienceID,c.generation].every(id)&&
    (c.platform==="apns"||c.platform==="fcm")&&modeValid(c.mode);
}
function aad(c:PushContext,v:number):Uint8Array {
  if(!contextValid(c)||!version(v))throw new Error("invalid Push protection context");
  return te.encode(JSON.stringify(["CirclePost/1/push-token",c.origin,c.circleID,c.memberID,c.subscriptionID,c.platform,c.mode,c.audienceID,c.generation,v]));
}
function validToken(token:string):Uint8Array {
  if(typeof token!=="string"||/[\u0000-\u001f\u007f]/.test(token))throw new Error("invalid Push token");
  const b=te.encode(token);
  if(b.length<1||b.length>TOKEN_BYTES||td.decode(b)!==token)throw new Error("invalid Push token");
  return b;
}
export function freshGeneration():string {
  const b=crypto.getRandomValues(new Uint8Array(16));
  return btoa(String.fromCharCode(...b)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
export async function importPushRoot(raw:Uint8Array):Promise<CryptoKey>{
  if(raw.length!==ROOT_BYTES)throw new Error("invalid Push root");
  return crypto.subtle.importKey("raw",new Uint8Array(raw),"HKDF",false,["deriveKey"]);
}
function rootValid(r:RootVersion):boolean{
  return version(r.version)&&r.key.type==="secret"&&!r.key.extractable&&r.key.algorithm.name==="HKDF"&&r.key.usages.length===1&&r.key.usages[0]==="deriveKey";
}
async function derive(root:CryptoKey,salt:Uint8Array,info:Uint8Array,usage:KeyUsage):Promise<CryptoKey>{
  return crypto.subtle.deriveKey({name:"HKDF",hash:"SHA-256",salt:new Uint8Array(salt),info:new Uint8Array(info)},root,{name:"AES-GCM",length:256},false,[usage]);
}
async function encrypt(root:RootVersion,c:PushContext,token:string):Promise<ProtectedToken>{
  const info=aad(c,root.version),b=validToken(token);
  const plain=new Uint8Array(TOKEN_BYTES+2);
  new DataView(plain.buffer).setUint16(0,b.length,false);
  plain.set(b,2);
  try{
    const salt=crypto.getRandomValues(new Uint8Array(32)),iv=crypto.getRandomValues(new Uint8Array(12));
    const key=await derive(root.key,salt,info,"encrypt");
    const ct=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:new Uint8Array(info),tagLength:128},key,plain));
    const envelope=new Uint8Array(ENVELOPE_BYTES);
    envelope[0]=1;envelope.set(salt,1);envelope.set(iv,33);envelope.set(ct,45);
    if(ct.length!==TOKEN_BYTES+2+16)throw new Error("unexpected protected length");
    return {keyVersion:root.version,envelope};
  }finally{plain.fill(0);b.fill(0);}
}
async function decrypt(root:RootVersion,c:PushContext,record:ProtectedToken):Promise<string>{
  const info=aad(c,record.keyVersion),e=new Uint8Array(record.envelope);
  if(root.version!==record.keyVersion||e.length!==ENVELOPE_BYTES||e[0]!==1)throw new Error("invalid protected token");
  const salt=e.slice(1,33),iv=e.slice(33,45),ct=e.slice(45);
  const key=await derive(root.key,salt,info,"decrypt");
  const plain=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv,additionalData:new Uint8Array(info),tagLength:128},key,ct));
  try{
    if(plain.length!==TOKEN_BYTES+2)throw new Error("invalid protected token");
    const length=new DataView(plain.buffer).getUint16(0,false);
    if(length<1||length>TOKEN_BYTES||plain.subarray(2+length).some(b=>b!==0))throw new Error("invalid protected token");
    const token=td.decode(plain.subarray(2,2+length));
    const checked=validToken(token);checked.fill(0);
    return token;
  }finally{plain.fill(0);}
}
export interface TokenProtector {
  readonly writeVersion:number;
  seal(c:PushContext,token:string):Promise<ProtectedToken>;
  open(c:PushContext,record:ProtectedToken):Promise<string>;
  rewrap(c:PushContext,record:ProtectedToken):Promise<ProtectedToken|undefined>;
}
/** At most one predecessor, current-only writes. Deployment must enforce
 * durable version monotonicity and disable compromised roots externally. */
export function createTokenProtector(current:RootVersion,predecessor?:RootVersion):TokenProtector{
  if(!rootValid(current)|| (predecessor&&(!rootValid(predecessor)||predecessor.version>=current.version||predecessor.key===current.key)))throw new Error("invalid Push keyring");
  const write={...current},read=predecessor?{...predecessor}:undefined;
  const resolve=(v:number)=>v===write.version?write:read?.version===v?read:undefined;
  const open=async(c:PushContext,r:ProtectedToken):Promise<string>=>{
    try{const root=resolve(r.keyVersion);if(!root)throw new Error();return await decrypt(root,c,r);}
    catch{throw new Error("Push protection unavailable");}
  };
  return Object.freeze({
    writeVersion:write.version,
    async seal(c:PushContext,token:string){try{return await encrypt(write,c,token);}catch{throw new Error("Push protection unavailable");}},
    open,
    async rewrap(c:PushContext,r:ProtectedToken){
      if(r.keyVersion===write.version)return undefined;
      try{const token=await open(c,r);return await encrypt(write,c,token);}catch{throw new Error("Push protection unavailable");}
    }
  });
}
export function sameGeneration(a:PushContext,b:PushContext):boolean{
  return contextValid(a)&&contextValid(b)&&a.origin===b.origin&&a.circleID===b.circleID&&a.memberID===b.memberID&&
    a.subscriptionID===b.subscriptionID&&a.generation===b.generation&&a.platform===b.platform&&a.mode===b.mode&&a.audienceID===b.audienceID;
}
export function canAdmitDispatch(circleState:string,memberState:string,queued:PushContext,current:PushContext|undefined):boolean{
  return circleState==="active"&&memberState==="active"&&!!current&&sameGeneration(queued,current);
}
/** AC-04: only qualified native evidence can cause generation-scoped deletion.
 * The current registration second and trusted comparable clock are supplied by
 * the coordinator, never by the native mapper. No raw vendor reply here. */
export function canInvalidate(circleState:string,dispatched:PushContext,current:PushContext|undefined,outcome:DispatchOutcome,registeredAtSecond?:number,apnsClockComparable=false,clockErrorBoundMs?:number):boolean{
  if(circleState!=="active"||!current||!sameGeneration(dispatched,current)||typeof outcome!=="object"||outcome===null||outcome.kind!=="invalid"||outcome.platform!==current.platform)return false;
  if(outcome.platform==="fcm")return Object.keys(outcome).length===2;
  if(!apnsClockComparable||typeof registeredAtSecond!=="number"||!Number.isSafeInteger(registeredAtSecond)||registeredAtSecond<0||typeof clockErrorBoundMs!=="number"||!Number.isSafeInteger(clockErrorBoundMs)||clockErrorBoundMs<0)return false;
  const threshold=(registeredAtSecond+1)*1000+clockErrorBoundMs;
  return Number.isSafeInteger(threshold)&&Object.keys(outcome).length===3&&Number.isSafeInteger(outcome.invalidatedAtMs)&&outcome.invalidatedAtMs>=threshold;
}
export function canRewrap(circleState:string,old:TokenSnapshot,current:TokenSnapshot|undefined,replacement:ProtectedToken,writeVersion:number):boolean{
  return circleState==="active"&&!!current&&sameGeneration(old.context,current.context)&&
    old.protectedToken.keyVersion===current.protectedToken.keyVersion&&
    replacement.keyVersion===writeVersion&&replacement.keyVersion>old.protectedToken.keyVersion&&
    old.protectedToken.envelope.length===ENVELOPE_BYTES&&current.protectedToken.envelope.length===ENVELOPE_BYTES&&
    replacement.envelope.length===ENVELOPE_BYTES&&replacement.envelope[0]===1&&
    old.protectedToken.envelope.every((b,i)=>b===current.protectedToken.envelope[i]);
}
export type NativeOutcome="accepted"|"transient"|{kind:"invalid";platform:"fcm"}|{kind:"invalid";platform:"apns";invalidatedAtMs:number};
export type DispatchOutcome=NativeOutcome|"skipped";
export interface NativeDispatchInput {token:string;mode:Mode;event:Readonly<{event:"circlepost.activity"}>}
export interface NativeAdapter {readonly audienceID:string;readonly modes:readonly Mode[];send(input:NativeDispatchInput):Promise<NativeOutcome>}
export type Adapters=Readonly<Partial<Record<Platform,NativeAdapter>>>;
const EVENT=Object.freeze({event:"circlepost.activity"} as const);
/** Only call after a serialized current-generation admission. No real native
 * transport here; adapter credentials and endpoints are trusted static config.
 * No return of raw error or token. In-flight admission can outlive closure. */
export async function dispatchAdmitted(snapshot:TokenSnapshot,protector:TokenProtector,adapters:Adapters):Promise<DispatchOutcome>{
  try{
    const c=snapshot.context;
    if(!contextValid(c))return "skipped";
    const adapter=adapters[c.platform];
    if(!adapter||adapter.audienceID!==c.audienceID||!adapter.modes.includes(c.mode))return "skipped";
    const token=await protector.open(c,snapshot.protectedToken);
    const outcome=await adapter.send({token,mode:c.mode,event:EVENT});
    if(outcome==="accepted"||outcome==="transient")return outcome;
    if(outcome&&typeof outcome==="object"&&outcome.kind==="invalid"&&outcome.platform===c.platform){
      if(outcome.platform==="fcm"&&Object.keys(outcome).length===2)return {kind:"invalid",platform:"fcm"};
      if(outcome.platform==="apns"&&Object.keys(outcome).length===3&&Number.isSafeInteger(outcome.invalidatedAtMs)&&outcome.invalidatedAtMs>=0)return {kind:"invalid",platform:"apns",invalidatedAtMs:outcome.invalidatedAtMs};
    }
    return "transient";
  }catch{return "transient";}
}
