import schemaSQL from "./schema-text.mjs";
import {verifyExistingRequest, takeVerifiedRequest, strictlyValidPublicKey} from "./http-auth.mjs";
import {strictJSON} from "./strict-json.mjs";
import {canonicalProvisionShape,validateStoredFormation} from "./formation-descriptor.mjs";
import {validateServiceOffer, requirePinnedOffer, SELECT_CIRCLE_OFFER, MAX_UTC_SECOND, retentionDeadline, OFFER_COLUMNS, offerBindings} from "./service-offer.mjs";
import {prepareFirstProvision,checkPreparedFirst,rawFromOwnedEnvelope,validFirstProofTime as validProofTime} from "./first-provision.mjs";

// Internal C03.3C.2 authenticated existing-Circle candidate. Public ingress,
// first provision, namespace custody and real clock/output remain gated.
// This is a fresh-store schema; there is no upgrade path from another schema.
// The CircleID is the Provider-assigned value supplied by
// the namespace in the internal scope; it is never read from the descriptor.
const SCHEMA_VERSION="cda-draft21-e04-c02-r1";
// Explicit logical retirement seal in the existing local registry. It is
// NOT a schema upgrade, independent authority, timestamp or receipt.
// All private tables must be empty; only migration metadata remains. There
// is no CircleID tombstone (CP-FP-001 §6.3): a sealed store is never a
// fresh-admission target because it is not empty, and the namespace never
// reissues a CircleID (it releases the record and generates fresh IDs).
const RETIRED_VERSION="cda-draft21-e04-c034-retired";
const RETIRE_PRIVATE_TABLES=Object.freeze(["messages","request_nonces","push_subscriptions","leave_receipts","formation_confirmations","authorization_key_rotations","member_resource_windows","member_authorization_keys","members","circle_meta"]);
const retireDeferred=reason=>({kind:"retirement-deferred",reason});

const MAX_SEQUENCE=18446744073709551614n, MAX_FLOOR=MAX_SEQUENCE+1n;
const FIRST_ADMISSION_SECONDS=86400, LEAVE_RECEIPT_SECONDS=86400, FUTURE_CREATED_SECONDS=60, MAX_SIGNATURE_SECONDS=300;
const MAX_PAGE_ROWS=100, MAX_PAGE_BYTES=524288;
const ROTATION_SECONDS=3600, MAX_LIFETIME_KEYS=64;
const isID=v=>typeof v==="string"&&v.length===22&&ID.test(v);
const formationOperation=kind=>kind==="activate"||kind==="abort"||kind==="provision";
const controlOperation=kind=>kind==="leave"||kind==="rotation-register"||kind==="rotation-confirm"||formationOperation(kind);
const pushOperation=kind=>kind==="push-register"||kind==="push-unregister";
const FORMATION_SECONDS=86400, FORMATION_TERMINAL_GRACE=300;
const isCommitment=v=>typeof v==="string"&&v.length===43&&/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(v);
// Engineering work bound, NOT a new advertised offer or qualified capacity.
// Every partial maintenance/audit cut denies service, without exposing a page.
export const STORAGE_BATCH_ROWS=128;
const MESSAGE_ID=/^m1\.(0|[1-9][0-9]{0,11})\.([A-Za-z0-9_-]{21}[AQgw])$/;
const ID=/^[A-Za-z0-9_-]{21}[AQgw]$/;
const DECIMAL=/^(0|[1-9][0-9]*)$/;
const denied=(status,code,extra={})=>({kind:"denied",status,code,...extra});
const unavailable=()=>denied(503,"circlepost.delivery_service_unavailable");
// A cut that removed a full batch of expired rows and left more. It committed
// its progress and granted nothing; the caller repeats the whole cut.
const BACKLOG=Object.freeze(unavailable());
// Repeated cuts per request. A larger backlog answers 503 and continues with
// the next request.
const DRAIN_STEPS=128;
const unauthorized=()=>denied(401,"circlepost.authentication_failed");
const signatureExpired=()=>denied(401,"circlepost.signature_expired");
const hex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");
function base64url(bytes){
 let binary="";for(const b of bytes)binary+=String.fromCharCode(b);
 return btoa(binary).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
}
function asBytes(v){
 if(v instanceof Uint8Array)return new Uint8Array(v);
 if(v instanceof ArrayBuffer)return new Uint8Array(v.slice(0));
 if(ArrayBuffer.isView(v))return new Uint8Array(v.buffer.slice(v.byteOffset,v.byteOffset+v.byteLength));
 throw Error("invalid SQLite BLOB");
}
function int(v,lo=0,hi=Number.MAX_SAFE_INTEGER){
 if(typeof v!=="number"||!Number.isSafeInteger(v)||v<lo||v>hi)throw Error("invalid safe integer");
 return v;
}
function seq(v,limit=MAX_SEQUENCE){
 if(typeof v!=="string"||v.length>20||!DECIMAL.test(v)||DECIMAL.exec(v)?.[0]!==v)throw Error("invalid sequence");
 const n=BigInt(v);if(n>limit)throw Error("sequence outside domain");return n;
}
function issued(id){
 const m=typeof id==="string"?MESSAGE_ID.exec(id):null;
 if(!m||m[0]!==id)throw Error("invalid MessageID");
 return int(Number(m[1]),0,MAX_UTC_SECOND-FIRST_ADMISSION_SECONDS);
}
function pageLimit(v){
 if(v===undefined)return MAX_PAGE_ROWS;
 if(typeof v!=="string"||v.length>4096||!/^[1-9][0-9]*$/.test(v)||/[^\d]/.test(v))throw Error("invalid Fetch limit");
 return v.length>3?MAX_PAGE_ROWS:Math.min(Number(v),MAX_PAGE_ROWS);
}
// Stored rotation timestamps are canonical decimal UTC seconds in the
// existing TEXT columns. Wire status projects canonical RFC3339 seconds.
function storedSecond(v){
 if(typeof v!=="string"||v.length>12||!DECIMAL.test(v)||DECIMAL.exec(v)?.[0]!==v)throw Error("invalid stored UTC second");
 return int(Number(v),0,MAX_UTC_SECOND);
}
function decodeRotationBody(bytes){
 let value;
 try{value=strictJSON(bytes);}catch{return denied(400,"circlepost.invalid_request");}
 if(value===null||typeof value!=="object"||Array.isArray(value)||Object.keys(value).length!==2||
  !Object.hasOwn(value,"algorithm")||!Object.hasOwn(value,"publicKey")||
  value.algorithm!=="ed25519"||typeof value.publicKey!=="string")return denied(400,"circlepost.invalid_request");
 // A valid representation and strict point precede
 // identity/material reuse, pending and budget diagnostics. No state leak.
 const raw=value.publicKey;
 if(raw.length!==43||!/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(raw))return denied(422,"circlepost.semantic_error");
 try{
  const key=Uint8Array.from(atob(raw.replace(/-/g,"+").replace(/_/g,"/")+"="),c=>c.charCodeAt(0));
  if(key.length!==32||base64url(key)!==raw||!strictlyValidPublicKey(key))return denied(422,"circlepost.semantic_error");
  return {kind:"valid-key",key};
 }catch{return denied(422,"circlepost.semantic_error");}
}
// The two-field activation/abort body is a closed ASCII-only JCS object.
// Full descriptor handling uses the separate pure formation validator.
function decodeFormationConfirmation(bytes){
 try{
  const v=strictJSON(bytes);
  if(!v||typeof v!=="object"||Array.isArray(v)||Object.keys(v).length!==2||
   !Object.hasOwn(v,"formationID")||!Object.hasOwn(v,"rosterCommitment")||
   !isID(v.formationID)||!isCommitment(v.rosterCommitment))return null;
  const exact=Object.freeze({formationID:v.formationID,rosterCommitment:v.rosterCommitment});
  return bytesEqual(new TextEncoder().encode(JSON.stringify(exact)),bytes)?exact:null;
 }catch{return null;}
}
function cloneOperation(input){
 if(!input||typeof input!=="object")throw Error("invalid operation");
 if(input.kind==="head"||input.kind==="leave")return Object.freeze({kind:input.kind});
 // Push is not offered: neither the subscription nor the body is interpreted.
 if(pushOperation(input.kind))return Object.freeze({kind:input.kind});
 if(input.kind==="provision"){
  if(!(input.payload instanceof Uint8Array)||!input.payload.length||input.payload.length>16384)throw Error("invalid provision binding");
  const body=new Uint8Array(input.payload);
  return Object.freeze({kind:"provision",body,canonicalShape:canonicalProvisionShape(body)});
 }
 if(formationOperation(input.kind)){
  if(!(input.payload instanceof Uint8Array)||!input.payload.length||input.payload.length>16384)throw Error("invalid formation binding");
  // Parse only after the actual signature/digest verifier. Malformed body
  // is classified after current eligibility; terminal proof requires exact
  // matching scope and receives no diagnostic for unrelated content.
  return Object.freeze({kind:input.kind,binding:decodeFormationConfirmation(input.payload)});
 }
 if(input.kind==="rotation-confirm"){
  if(!isID(input.keyID))throw Error("invalid rotation target");
  return Object.freeze({kind:input.kind,newKeyID:input.keyID});
 }
 if(input.kind==="rotation-register"){
  if(!isID(input.keyID)||!(input.payload instanceof Uint8Array)||!input.payload.length||input.payload.length>16384)throw Error("invalid rotation binding");
  return Object.freeze({kind:input.kind,newKeyID:input.keyID,body:new Uint8Array(input.payload)});
 }
 if(input.kind==="fetch"){seq(input.after,MAX_FLOOR);return Object.freeze({kind:"fetch",after:input.after,pageLimit:pageLimit(input.limit)});}
 if(input.kind==="append"){
  issued(input.messageID);seq(input.atHead);
  if(!(input.payload instanceof Uint8Array)||input.payload.byteLength<1||input.payload.byteLength>65536)throw Error("invalid payload");
  return Object.freeze({kind:"append",messageID:input.messageID,atHead:input.atHead,payload:new Uint8Array(input.payload)});
 }
 throw Error("unsupported operation");
}
const isoSecond=s=>new Date(int(s,0,MAX_UTC_SECOND)*1000).toISOString().replace(".000Z","Z");
const bytesEqual=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
// Two explicit range seeks are essential: SQLite can plan an expression
// row-value comparison or equivalent OR as a full index scan despite LIMIT.
// Keep these exact statements inspectable by the local query-plan witness.
export const STORAGE_QUERIES=Object.freeze({
 sameLength:"SELECT sequence,stored_at AS storedAt,length(payload) AS bytes FROM messages WHERE length(sequence)=? AND sequence>? ORDER BY sequence LIMIT ?",
 longer:"SELECT sequence,stored_at AS storedAt,length(payload) AS bytes FROM messages WHERE length(sequence)>? ORDER BY length(sequence),sequence LIMIT ?",
 capacityPrefix:"WITH same AS MATERIALIZED (SELECT sequence,stored_at,length(payload) AS bytes FROM messages WHERE length(sequence)=? AND sequence>? ORDER BY sequence LIMIT ?), "+
  "longer AS (SELECT sequence,stored_at,length(payload) AS bytes FROM messages WHERE length(sequence)>? ORDER BY length(sequence),sequence LIMIT max(0,?-(SELECT count(*) FROM same))), "+
  "bounded AS (SELECT * FROM same UNION ALL SELECT * FROM longer), "+
  "prefix AS (SELECT sequence,stored_at,SUM(bytes) OVER (ORDER BY length(sequence),sequence ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS freed,"+
  "ROW_NUMBER() OVER (ORDER BY length(sequence),sequence) AS n FROM bounded) "+
  "SELECT sequence,stored_at AS storedAt,freed,n FROM prefix WHERE freed>=? AND n>=? ORDER BY n LIMIT 1",
 expiredMessage:"SELECT 1 AS found FROM messages WHERE stored_at<=? ORDER BY stored_at LIMIT 1",
 expiredNonce:"SELECT 1 AS found FROM request_nonces WHERE expires_at<? LIMIT 1",
 pruneNonce:"DELETE FROM request_nonces WHERE rowid IN (SELECT rowid FROM request_nonces WHERE expires_at<? ORDER BY expires_at LIMIT ?)"
});
const marker=m=>JSON.stringify([m.headSequence,m.retentionFloor,m.retainedMessageCount,m.retainedPayloadBytes]);

// Explicit wire projection: internal kinds, counters, diagnostic strings and
// raw buffers never become response fields. All results bypass HTTP caches.
function responseFor(r){
 const headers={"Cache-Control":"no-store"};
 let body,cap=16384;
 if(r.kind==="denied"){
  const title=r.status===401?"Authentication failed.":r.status===503?"Provider unavailable.":"Request denied.";
  body={type:"about:blank",title,status:r.status,code:r.code};
  if(r.code==="circlepost.authentication_required")body.title="Authentication required.";
  if(r.code==="circlepost.resource_not_found")body.title="Resource not found.";
  if(r.code==="circlepost.cursor_expired")Object.assign(body,{requestedCursor:r.requestedCursor,retentionFloor:r.retentionFloor,head:r.head});
  if(r.status===401)headers["WWW-Authenticate"]='CirclePost-Signature realm="circlepost-v1"';
  if(r.status===429)headers["Retry-After"]=String(int(r.retryAfter,1,7776000));
  headers["Content-Type"]="application/problem+json";
 }else{
  headers["Content-Type"]="application/json";
  if(r.kind==="head"){
   body={state:r.state,head:r.head,retentionFloor:r.retentionFloor,minimumRetentionSeconds:r.minimumRetentionSeconds};
   if(r.state==="closed")body.closedAt=r.closedAt;
  }else if(r.kind==="fetch"){
   cap=1048576;
   body={messages:r.messages.map(m=>({messageID:m.messageID,senderMemberID:m.senderMemberID,sequence:m.sequence,storedAt:isoSecond(m.storedAt),payload:base64url(m.payload)})),nextCursor:r.nextCursor,headAtRead:r.headAtRead,retentionFloorAtRead:r.retentionFloorAtRead,hasMore:r.hasMore,stateAtRead:r.stateAtRead};
   if(r.stateAtRead==="closed")body.closedAt=r.closedAt;
  }else if(r.kind==="formation"){
   body={circleID:r.circleID,state:r.state,rosterCommitment:r.rosterCommitment,rosterSize:r.rosterSize,confirmationsReceived:r.confirmationsReceived,formationID:r.formationID,expiresAt:r.expiresAt,formationOutcome:r.formationOutcome};
  }else if(r.kind==="rotation"){
   body={memberID:r.memberID,oldKeyID:r.oldKeyID,newKeyID:r.newKeyID,state:r.state,createdAt:isoSecond(r.createdAt),expiresAt:isoSecond(r.expiresAt)};
   if(r.state==="confirmed")body.confirmedAt=isoSecond(r.confirmedAt);
  }else if(r.kind==="leave"){
   body={circleID:r.circleID,memberID:r.memberID,state:"closed",closedAt:r.closedAt,finalHead:r.finalHead,departedAt:r.departedAt,receiptExpiresAt:r.receiptExpiresAt};
  }else if(r.kind==="append"||r.kind==="append-retry"){
   body={messageID:r.messageID,sequence:r.sequence,payloadDigest:r.payloadDigest,storedAt:r.storedAt};
  }else throw Error("unrecognized internal result");
 }
 const content=new TextEncoder().encode(JSON.stringify(body));
 if(content.length>cap)throw Error("response content bound");
 return new Response(content,{status:r.status,headers});
}


export class DeliveryStore {
 #grants=new WeakMap();
 #verified=new WeakSet();
 #lastObserved=-1;
 #storage;
 #clock;
 #revoked=false;
 #initialized=false;
 #audit=null;
 #checked=null;
 #scope;
 constructor(storage,clock=()=>({now:0,trustworthy:false,executionQualified:false}),scope){
  this.#storage=storage;this.#clock=clock;
  // Scope is independently supplied by the internal caller, never inferred
  // from the stored offer or from an unauthenticated request.
  if(scope!==undefined){
   // circleID: provider-assigned (namespace record). formationID: optional
   // FormationID resolved by the namespace for the formation routes; it is
   // REQUIRED for the private reserved first-provision bootstrap.
   if(!isID(scope.circleID))throw Error("invalid internal Circle scope");
   if(scope.formationID!==undefined&&(!isID(scope.formationID)||scope.formationID===scope.circleID))throw Error("invalid internal formation scope");
   this.#scope=Object.freeze({circleID:scope.circleID,formationID:scope.formationID,offer:validateServiceOffer(scope.offer)});
  }
 }
 #rows(query,...args){return this.#storage.sql.exec(query,...args).toArray();}
 #one(query,...args){const r=this.#rows(query,...args);if(r.length!==1)throw Error("invalid row cardinality");return r[0];}
 #exec(query,...args){this.#storage.sql.exec(query,...args);}
 #cut(f){
  try{return this.#storage.transactionSync(f);}
  catch{this.revokeExecution();return unavailable();}
 }
 // Expired nonces and messages of a busy Circle that was quiet for a while
 // exceed one batch. Every repetition is its own bounded transaction, samples
 // the clock and checks eligibility again.
 #drainedCut(f){
  for(let i=0;i<DRAIN_STEPS;i++){
   const result=this.#cut(f);
   if(result!==BACKLOG)return result;
  }
  return unavailable();
 }
 // "_cf_" names belong to the Workers runtime, which keeps the alarm in such a
 // table. It refuses them in statements of ours, so they carry none of our data.
 #catalog(){return JSON.stringify(this.#rows("SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND name NOT GLOB '_cf_*' ORDER BY type,name"));}
 #tables(){return this.#rows("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT GLOB '_cf_*' ORDER BY name").map(r=>r.name);}
 async #schemaHash(){return hex(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(schemaSQL))));}
 #installEmptySchema(hash){
  if(this.#tables().length!==0)throw Error("reserved bootstrap is not empty");
  this.#exec(schemaSQL);
  this.#exec("INSERT INTO circlepost_schema_migrations(version,schema_sha256,catalog_sql) VALUES (?,?,?)",SCHEMA_VERSION,hash,this.#catalog());
 }
 #registry(hash){
  if(!this.#tables().includes("circlepost_schema_migrations"))throw Error("unversioned/legacy Circle schema");
  const v=this.#one("SELECT version,schema_sha256,catalog_sql FROM circlepost_schema_migrations");
  if(v.schema_sha256!==hash||v.catalog_sql!==this.#catalog())throw Error("schema version or catalog drift");
  return v.version;
 }
 #validateSchema(hash){
  if(this.#registry(hash)!==SCHEMA_VERSION)throw Error("schema version or catalog drift");
 }
 #retiredSeal(hash){
  if(this.#registry(hash)!==RETIRED_VERSION)return false;
  const expected=["circlepost_schema_migrations",...RETIRE_PRIVATE_TABLES].sort();
  if(JSON.stringify(this.#tables())!==JSON.stringify(expected))throw Error("invalid retirement seal");
  for(const name of RETIRE_PRIVATE_TABLES)if(this.#rows("SELECT 1 FROM "+name+" LIMIT 1").length)throw Error("retired Circle retains live rows");
  return true;
 }
 async initialize(){
  // Historical isolated component fixtures only; public/routed existing
  // operations must use openExisting(), never create a schema on absence.
  if(this.#initialized)return;
  const hash=await this.#schemaHash();
  this.#storage.transactionSync(()=>{
   if(this.#tables().length===0)this.#installEmptySchema(hash);
   else this.#validateSchema(hash);
  });
  this.#initialized=true;
 }
 async openExisting(){
  let sealed;
  try{
   if(this.#revoked||!this.#scope)throw Error("unqualified existing Circle");
   const hash=await this.#schemaHash();
   if(this.#revoked)throw Error("unqualified existing Circle");
   sealed=this.#storage.transactionSync(()=>{
    if(this.#retiredSeal(hash))return true;
    this.#validateSchema(hash);
    if(!this.#readMeta())throw Error("committed record without existing Circle");
    return false;
   });
  }catch(error){this.revokeExecution();throw error;}
  if(sealed){
   // A valid final seal denies ordinary service, but is not corruption.
   // Preserve only the ability of private qualified maintenance to report
   // the exact current seal for a lost namespace retirement acknowledgment.
   this.#closeRetiredExecution();
   throw Error("retired Circle unavailable");
  }
  this.#initialized=true;
 }
 #closeRetiredExecution(){
  this.#initialized=false;this.#grants=new WeakMap();this.#verified=new WeakSet();this.#audit=null;this.#checked=null;
 }
 // Only the private namespace reservation delivery binding may invoke this
 // on its reserved target. Not exposed by handleExistingRequest or public
 // Worker. No boolean supplied by a user establishes that binding.
 async commitReservedFirstProvision(ownedEnvelope){
  if(this.#initialized||this.#revoked||!this.#scope||this.#scope.formationID===undefined)return unavailable();
  try{
   // Fresh admission requires a completely empty store; a retirement seal
   // (migration metadata only) is never empty and can never be re-provisioned.
   if(this.#tables().length!==0)return unavailable();
   const prepared=await prepareFirstProvision(rawFromOwnedEnvelope(ownedEnvelope),this.#scope.offer,scope=>
    scope.origin===this.#scope.offer.origin&&!Object.hasOwn(scope,"circleID")&&scope.formationID===this.#scope.formationID&&!this.#revoked&&this.#tables().length===0,
    ()=>this.#sampleClock(null));
   if(prepared.kind!=="prepared-first-proof")return prepared;
   const hash=await this.#schemaHash();
   if(this.#revoked)return unavailable();
   const committed=this.#cut(()=>{
    const now=this.#sampleClock(null),facts=checkPreparedFirst(prepared,now);
    if(facts.kind!=="local-provision-facts")return facts;
    if(this.#initialized||this.#tables().length!==0)return unavailable();
    const D=prepared.validated.descriptor,C=prepared.validated.formationContextCommitment,R=prepared.validated.rosterCommitment;
    if(D.formationID!==this.#scope.formationID||D.deliveryOrigin!==this.#scope.offer.origin)return unauthorized();
    // Fresh schema and the entire immutable state + first creator proof
    // are one native transaction; rollback leaves no partial Circle.
    this.#installEmptySchema(hash);
    const cols=["singleton","circle_state","circle_id","formation_id","formation_profile",...OFFER_COLUMNS,
     "creator_member_id","formation_issued_at","formation_expires_at","formation_outcome",
     "formation_context_commitment","formation_descriptor_jcs","roster_commitment","created_at","last_retention_second"];
    const vals=[1,"pending",this.#scope.circleID,D.formationID,D.formationProfile,...offerBindings(this.#scope.offer),
     D.creatorMemberID,D.issuedAt,D.expiresAt,"pending",C,prepared.validated.descriptorJCS,R,String(now),now];
    this.#exec("INSERT INTO circle_meta("+cols.join(",")+") VALUES ("+vals.map(()=>"?").join(",")+")",...vals);
    for(const member of D.roster){
     const key=member.authorizationKey,bytes=Uint8Array.from(atob(key.publicKey.replace(/-/g,"+").replace(/_/g,"/")+"="),c=>c.charCodeAt(0));
     this.#exec("INSERT INTO members(member_id,initial_key_id,member_state) VALUES (?,?,'pending')",member.memberID,key.keyID);
     this.#exec("INSERT INTO member_authorization_keys(member_id,key_id,algorithm,public_key,key_state,registered_at) VALUES (?,?,'ed25519',?,'pending',?)",member.memberID,key.keyID,bytes,String(now));
     this.#exec("INSERT INTO member_resource_windows(member_id,minute_bucket,data_count,control_count,day_bucket,new_appends) VALUES (?,?,0,?,?,0)",member.memberID,Math.floor(now/60),member.memberID===D.creatorMemberID?1:0,Math.floor(now/86400));
    }
    const proof=prepared.proof;
    this.#exec("INSERT INTO request_nonces(member_id,key_id,nonce,expires_at,consumed_at) VALUES (?,?,?,?,?)",proof.scope.memberID,proof.scope.keyID,proof.nonce,proof.expiresAt,now);
    const meta=this.#readMeta();
    this.#assertFormationSnapshot(meta,prepared.validated);
    const status=this.#formationResponse(meta,now,201);
    if(status.state!=="pending"||status.confirmationsReceived!==0||this.#one("SELECT count(*) AS n FROM request_nonces").n!==1)throw Error("initial Circle invariant");
    return {...status,kind:"committed-first-provision"};
   });
   if(committed.kind!=="committed-first-provision")return committed;
   // Do NOT open existing-service authority here; only the committed
   // namespace route may subsequently openExisting() on this store.
   // Native private acknowledgment only after durability, never publish
   // HTTP 201 from this Circle. Namespace must commit custody publication.
   await this.#storage.sync();
   if(this.#revoked||this.#sampleClock(null)===null)return unavailable();
   return committed;
  }catch{this.revokeExecution();return unavailable();}
 }
 // Private maintenance only; coordinator calls this for a COMMITTED ID.
 // No public route, user bool, administrative override or restore path.
 // Run under the same exclusive qualified Circle writer as ordinary cuts.
 // A sealed logical retirement is idempotent on a fresh qualified current
 // execution; absence of metadata alone is NEVER a cleanup acknowledgment.
 async retireCommittedCircle(){
  if(!this.#scope||this.#revoked)return unavailable();
  try{
   const hash=await this.#schemaHash();
   if(this.#revoked)return unavailable();
   const preliminary=this.#cut(()=>{
    if(this.#sampleClock(null)===null)return unavailable();
    if(this.#retiredSeal(hash))return {kind:"sealed"};
    this.#validateSchema(hash);
    const m=this.#readMeta();
    if(!m)throw Error("committed custody without existing Circle or retirement seal");
    if(this.#sampleClock(m)===null)return unavailable();
    if(m.circleState==="active")return retireDeferred("active");
    if(m.circleState==="pending"&&this.#lastObserved<m.formationExpiresAt)return retireDeferred("pending");
    return {kind:"inspect-terminal"};
   });
   if(preliminary.kind==="denied"||preliminary.kind==="retirement-deferred")return preliminary;
   let result;
   if(preliminary.kind==="sealed"){
    // Re-read the exact current seal in a native cut. No reconstruction
    // of an old volatile proof or release from an empty/missing database.
    result=this.#cut(()=>{
     if(this.#sampleClock(null)===null)return unavailable();
     if(!this.#retiredSeal(hash))throw Error("retirement seal changed");
     return {kind:"retirement-sealed",circleID:this.#scope.circleID,origin:this.#scope.offer.origin};
    });
   }else{
    const snapshot=await this.#prepareFormation();
    if(this.#revoked)return unavailable();
    result=this.#cut(()=>{
     const m=this.#readMeta();
     if(!m)throw Error("missing terminal state");
     const now=this.#sampleClock(m);if(now===null)return unavailable();
     this.#validateSchema(hash);this.#assertFormationSnapshot(m,snapshot);
     this.#advanceTime(now);
     if(m.circleState==="active")return retireDeferred("active");
     let current=m;
     if(current.circleState==="pending"){
      if(now<current.formationExpiresAt)return retireDeferred("pending");
      current=this.#terminatePending(current,"expired",null,now);
     }
     if(current.circleState!=="closed")throw Error("retirement requires terminal Circle");
     const facts=this.#formationFacts(current,now);
     if(current.formationOutcome==="activated"){
      if(now<retentionDeadline(current.closedAt,this.#scope.offer))return retireDeferred("ordinary-access");
      // All messages must predate closure; a later stored timestamp is
      // corruption, not permission to erase that live record.
      const last=this.#rows("SELECT stored_at AS storedAt FROM messages ORDER BY stored_at DESC LIMIT 1")[0];
      if(last&&int(last.storedAt,0,MAX_UTC_SECOND)>current.closedAt)throw Error("message after closure");
      const receipts=this.#rows("SELECT member_id AS memberID FROM leave_receipts ORDER BY member_id LIMIT 9");
      if(receipts.length>8)throw Error("too many Leave receipts");
      for(const row of facts.rows){
       const receipt=this.#leaveReceipt(current,row.memberID);
       if((row.memberState==="departed")!==!!receipt)throw Error("incoherent departure receipt");
       if(receipt){
        if(receipt.departedAt>now||this.#one("SELECT key_state AS state FROM member_authorization_keys WHERE member_id=? AND key_id=?",row.memberID,receipt.keyID).state!=="revoked")throw Error("incoherent receipt key/time");
        if(now<receipt.receiptExpiresAt)return retireDeferred("leave-receipt");
       }
      }
      if(receipts.some(r=>!facts.rows.some(m=>m.memberID===r.memberID)))throw Error("foreign Leave receipt");
     }else{
      // Inclusive historical proof admission; E+300 itself is eligible.
      if(now<=current.formationExpiresAt+FORMATION_TERMINAL_GRACE)return retireDeferred("formation-grace");
     }
     // Reconcile and expire in the existing exact bounded indexed batches.
     // Partial cuts NEVER release a live slot; C04 schedules retries.
     if(!this.#auditStep(current))return retireDeferred("log-audit");
     const refreshed=this.#refreshRetention(current,now);
     if(!refreshed)return retireDeferred("payload-batch");
     if(refreshed.retainedMessageCount!==0||refreshed.retainedPayloadBytes!==0||
        this.#rows("SELECT 1 FROM messages LIMIT 1").length)throw Error("unexpired payload at retirement");
     this.#exec(STORAGE_QUERIES.pruneNonce,now,STORAGE_BATCH_ROWS);
     if(this.#rows(STORAGE_QUERIES.expiredNonce,now).length)return retireDeferred("nonce-batch");
     // Retain every admitted nonce through expires_at INCLUSIVE.
     if(this.#rows("SELECT 1 FROM request_nonces LIMIT 1").length)return retireDeferred("nonce-window");
     const bounded=[["push_subscriptions",8],["leave_receipts",8],["formation_confirmations",8],
      ["authorization_key_rotations",512],["member_resource_windows",8],["member_authorization_keys",512],["members",8],["circle_meta",1]];
     for(const [table,max] of bounded)if(this.#rows("SELECT 1 FROM "+table+" LIMIT ?",max+1).length>max)throw Error("retirement metadata exceeds bound");
     // All applicable proof windows closed. Final bounded metadata removal
     // and explicit seal are ONE native transaction. Keep only the empty
     // schema and static implementation registry; no CircleID survives.
     for(const name of RETIRE_PRIVATE_TABLES)this.#exec("DELETE FROM "+name);
     this.#exec("UPDATE circlepost_schema_migrations SET version=? WHERE version=?",RETIRED_VERSION,SCHEMA_VERSION);
     if(!this.#retiredSeal(hash))throw Error("retirement seal not committed");
     return {kind:"retirement-sealed",circleID:this.#scope.circleID,origin:this.#scope.offer.origin};
    });
   }
   if(result.kind!=="retirement-sealed")return result;
   // No fresh operation or grant can survive the seal in this execution.
   this.#closeRetiredExecution();
   await this.#storage.sync();
   if(this.#revoked||this.#sampleClock(null)===null)return unavailable();
   return result;
  }catch{this.revokeExecution();return unavailable();}
 }
 /** A revoked store never serves again; its owner opens a fresh one. */
 get revoked(){return this.#revoked;}
 revokeExecution(){this.#revoked=true;this.#grants=new WeakMap();this.#verified=new WeakSet();this.#audit=null;this.#checked=null;}
 #sampleClock(meta){
  if(this.#revoked)return null;
  try{
   const s=this.#clock();
   if(s?.trustworthy!==true||s.executionQualified!==true)throw Error("unqualified time/execution");
   const now=int(s.now,0,MAX_UTC_SECOND);
   if(now<this.#lastObserved||(meta&&now<int(meta.lastRetentionSecond,0,MAX_UTC_SECOND)))throw Error("clock regression");
   if(this.#revoked)return null;
   this.#lastObserved=now;return now;
  }catch{this.revokeExecution();return null;}
 }
 #readMeta(){
  const rows=this.#rows("SELECT circle_id AS circleID,circle_state AS circleState,formation_outcome AS formationOutcome,"+
   "formation_id AS formationID,creator_member_id AS creatorMemberID,formation_issued_at AS formationIssuedAt,formation_expires_at AS formationExpiresAt,formation_abort_member_id AS formationAbortMemberID,roster_commitment AS rosterCommitment,"+
   "head_sequence AS headSequence,retention_floor AS retentionFloor,closed_at AS closedAt,final_head AS finalHead,"+
   "retained_message_count AS retainedMessageCount,retained_payload_bytes AS retainedPayloadBytes,"+
   "last_retention_second AS lastRetentionSecond FROM circle_meta WHERE singleton=1");
  if(rows.length===0)return null;
  if(rows.length!==1)throw Error("invalid Circle state");
  const m=rows[0];
  if(!this.#scope||m.circleID!==this.#scope.circleID||(this.#scope.formationID!==undefined&&m.formationID!==this.#scope.formationID))throw Error("scope mismatch");
  const offer=requirePinnedOffer(this.#scope.offer,this.#rows(SELECT_CIRCLE_OFFER));
  return {...m,...offer};
 }
 // Read only exact Circle/member/key scope. No body-key fallback, nonce
 // write or Circle initialization; caller has already entered an existing
 // isolated store. Real trusted routing/namespace admission is C03.4.
 #resolveExistingKey(scope){
  if(this.#revoked)throw Error("execution revoked");
  if(!this.#scope||!this.#routeScope(scope))return null;
  // Formation routes resolve by the stored FormationID, all other routes by
  // the stored Provider-assigned CircleID; both stay within this one Circle.
  const byFormation=Object.hasOwn(scope,"formationID");
  const rows=this.#rows("SELECT k.algorithm,k.public_key AS publicKey FROM circle_meta c "+
   "JOIN members m ON m.member_id=? JOIN member_authorization_keys k ON k.member_id=m.member_id AND k.key_id=? "+
   "WHERE c.singleton=1 AND c.circle_id=? AND c.formation_id=? AND c.provider_origin=?",
   scope.memberID,scope.keyID,this.#scope.circleID,byFormation?scope.formationID:this.#storedFormationID(),scope.origin);
  if(rows.length!==1)return null;
  return {...scope,algorithm:rows[0].algorithm,publicKey:asBytes(rows[0].publicKey)};
 }
 #storedFormationID(){return this.#one("SELECT formation_id AS formationID FROM circle_meta WHERE singleton=1").formationID;}
 // Exactly one route scope: {origin,formationID,memberID,keyID} for the
 // three formation routes or {origin,circleID,memberID,keyID} otherwise.
 #routeScope(scope,meta=null){
  if(!scope||typeof scope!=="object"||scope.origin!==this.#scope.offer.origin)return false;
  const f=Object.hasOwn(scope,"formationID"),c=Object.hasOwn(scope,"circleID");
  if(f===c)return false;
  if(c)return scope.circleID===this.#scope.circleID&&(meta===null||meta.circleID===scope.circleID);
  return isID(scope.formationID)&&(this.#scope.formationID===undefined||scope.formationID===this.#scope.formationID)&&
   (meta===null||meta.formationID===scope.formationID);
 }
 async verifyRequest(raw){
  if(!this.#initialized||this.#revoked||!this.#scope)return unavailable();
  try{
   const r=await verifyExistingRequest(raw,this.#scope.offer.origin,s=>this.#resolveExistingKey(s));
   if(this.#revoked){if(r.kind==="verified-request")takeVerifiedRequest(r.token);return unavailable();}
   if(r.kind==="verified-request")this.#verified.add(r.token);
   return r;
  }catch{this.revokeExecution();return unavailable();}
 }
 #readMatchingKey(meta,proof){
  if(!meta||meta.origin!==proof.origin||!this.#routeScope(proof,meta))return null;
  const members=this.#rows("SELECT m.member_state AS memberState,m.initial_key_id AS initialKeyID,k.key_state AS keyState,k.algorithm,k.public_key AS publicKey FROM members m "+
   "JOIN member_authorization_keys k ON k.member_id=m.member_id WHERE m.member_id=? AND k.key_id=?",proof.memberID,proof.keyID);
  if(members.length!==1)return null;
  const member=members[0];
  // Same immutable key identity with different material is not a normal
  // lifecycle denial: it is observed incoherent state. Fail closed and
  // irreversibly revoke this execution through the enclosing cut.
  if(member.algorithm!=="ed25519"||!bytesEqual(asBytes(member.publicKey),proof.publicKey))throw Error("immutable verification key mismatch");
  return member;
 }
 // The authorization class is re-derived at each cut. In particular a
 // first Leave cannot silently become an earned-receipt retry or a later
 // reader Leave. No receipt exception for another operation or key.
 #leaveReceipt(meta,memberID){
  const rows=this.#rows("SELECT authorizing_key_id AS keyID,departed_at AS departedAt,receipt_expires_at AS receiptExpiresAt FROM leave_receipts WHERE member_id=?",memberID);
  if(!rows.length)return null;
  if(rows.length!==1||meta.circleState!=="closed"||meta.formationOutcome!=="activated")throw Error("incoherent Leave receipt");
  const receipt=rows[0],cutoff=retentionDeadline(meta.closedAt,this.#scope.offer);
  if(!ID.test(receipt.keyID)||receipt.keyID.length!==22||int(receipt.departedAt,meta.closedAt,MAX_UTC_SECOND-LEAVE_RECEIPT_SECONDS)>=cutoff||
   int(receipt.receiptExpiresAt,0,MAX_UTC_SECOND)!==receipt.departedAt+LEAVE_RECEIPT_SECONDS)throw Error("invalid Leave receipt facts");
  return receipt;
 }
 #rotationRow(memberID,keyID){
  const rows=this.#rows("SELECT r.member_id AS memberID,r.new_key_id AS newKeyID,r.old_key_id AS oldKeyID,r.rotation_state AS state,r.created_at AS createdAt,r.expires_at AS expiresAt,r.confirmed_at AS confirmedAt,n.key_state AS newState,n.public_key AS publicKey,o.key_state AS oldState FROM authorization_key_rotations r JOIN member_authorization_keys n ON n.member_id=r.member_id AND n.key_id=r.new_key_id JOIN member_authorization_keys o ON o.member_id=r.member_id AND o.key_id=r.old_key_id WHERE r.member_id=? AND r.new_key_id=?",memberID,keyID);
  if(!rows.length)return null;
  if(rows.length!==1)throw Error("ambiguous rotation");
  const row=rows[0],createdAt=storedSecond(row.createdAt),expiresAt=storedSecond(row.expiresAt);
  if(!isID(row.oldKeyID)||!isID(row.newKeyID)||row.oldKeyID===row.newKeyID||expiresAt!==createdAt+ROTATION_SECONDS)throw Error("incoherent rotation interval");
  const confirmedAt=row.confirmedAt===null?null:storedSecond(row.confirmedAt);
  if((row.state==="confirmed")!==(confirmedAt!==null)||(confirmedAt!==null&&(confirmedAt<createdAt||confirmedAt>=expiresAt)))throw Error("incoherent confirmation time");
  return {...row,createdAt,expiresAt,confirmedAt,publicKey:asBytes(row.publicKey)};
 }
 #pendingRotations(){
  // Bounded by immutable roster and one-pending partial unique index.
  const rows=this.#rows("SELECT member_id AS memberID,new_key_id AS newKeyID FROM authorization_key_rotations WHERE rotation_state='pending' LIMIT 9");
  if(rows.length>8)throw Error("too many pending rotations");
  return rows.map(({memberID,newKeyID})=>{
   const r=this.#rotationRow(memberID,newKeyID);
   if(!r||r.state!=="pending"||r.newState!=="pending"||r.oldState!=="active")throw Error("incoherent pending rotation");
   if(this.#one("SELECT member_state AS state FROM members WHERE member_id=?",memberID).state!=="active")throw Error("pending rotation outside active membership");
   return r;
  });
 }
 #expireDueRotations(now){
  for(const r of this.#pendingRotations()){
   if(r.createdAt>now)throw Error("future committed rotation");
   if(now>=r.expiresAt){
    this.#exec("UPDATE member_authorization_keys SET key_state='expired' WHERE member_id=? AND key_id=? AND key_state='pending'",r.memberID,r.newKeyID);
    this.#exec("UPDATE authorization_key_rotations SET rotation_state='expired' WHERE member_id=? AND new_key_id=? AND rotation_state='pending'",r.memberID,r.newKeyID);
    const after=this.#rotationRow(r.memberID,r.newKeyID);
    if(after?.state!=="expired"||after.newState!=="expired"||after.oldState!=="active")throw Error("rotation expiry failed");
   }
  }
 }
 // Read a bounded immutable descriptor snapshot after actual proof verification,
 // hash with WebCrypto outside transactionSync, then compare the exact facts
 // INSIDE each cut. No async transaction or extra durable authority.
 #storedFormationBytes(){
  return this.#one("SELECT formation_descriptor_jcs AS descriptorJCS,formation_context_commitment AS C,roster_commitment AS R FROM circle_meta WHERE singleton=1");
 }
 async #prepareFormation(){
  const raw=this.#storedFormationBytes();
  const validated=await validateStoredFormation(asBytes(raw.descriptorJCS),raw.C,raw.R);
  if(validated.kind!=="validated-descriptor")throw Error("stored formation descriptor invalid");
  return validated;
 }
 #assertFormationSnapshot(meta,snapshot){
  if(!snapshot||snapshot.kind!=="validated-descriptor")throw Error("missing validated formation snapshot");
  const raw=this.#storedFormationBytes(),D=snapshot.descriptor;
  if(!bytesEqual(asBytes(raw.descriptorJCS),snapshot.descriptorJCS)||raw.C!==snapshot.formationContextCommitment||
     raw.R!==snapshot.rosterCommitment||meta.rosterCommitment!==snapshot.rosterCommitment||
     meta.circleID!==this.#scope.circleID||meta.origin!==D.deliveryOrigin||meta.creatorMemberID!==D.creatorMemberID||
     meta.formationID!==D.formationID||meta.formationIssuedAt!==D.issuedAt||meta.formationExpiresAt!==D.expiresAt||
     this.#one("SELECT formation_profile AS profile FROM circle_meta WHERE singleton=1").profile!==D.formationProfile)
   throw Error("stored immutable formation facts changed");
  // Cross-check every persisted initial key, not only the signing key.
  // Never substitute a current replacement key for the descriptor's key.
  const roster=this.#rows("SELECT m.member_id AS memberID,m.initial_key_id AS keyID,k.algorithm,k.public_key AS publicKey FROM members m LEFT JOIN member_authorization_keys k ON k.member_id=m.member_id AND k.key_id=m.initial_key_id ORDER BY m.member_id LIMIT 9");
  if(roster.length!==D.roster.length)throw Error("stored roster cardinality mismatch");
  for(let i=0;i<roster.length;i++){
   const a=roster[i],b=D.roster[i],k=b.authorizationKey;
   if(a.memberID!==b.memberID||a.keyID!==k.keyID||a.algorithm!==k.algorithm||base64url(asBytes(a.publicKey))!==k.publicKey)
    throw Error("stored immutable initial roster/key mismatch");
  }
 }
 #formationMatches(meta,op,snapshot){
  if(op.kind==="provision")return op.canonicalShape===true&&snapshot&&bytesEqual(op.body,snapshot.fullJCS);
  return op.binding!==null&&op.binding?.formationID===meta.formationID&&op.binding.rosterCommitment===meta.rosterCommitment;
 }
 #formationFacts(meta,now){
  const F=int(meta.formationIssuedAt,0,MAX_UTC_SECOND-FORMATION_SECONDS-601),E=int(meta.formationExpiresAt,FORMATION_SECONDS,MAX_UTC_SECOND-601);
  if(!isID(meta.formationID)||!isID(meta.creatorMemberID)||!isCommitment(meta.rosterCommitment)||E!==F+FORMATION_SECONDS||F>now)throw Error("incoherent formation scope/time");
  const rows=this.#rows("SELECT m.member_id AS memberID,m.initial_key_id AS initialKeyID,m.member_state AS memberState,k.key_state AS keyState,k.algorithm,length(k.public_key) AS keyBytes,c.member_id AS confirmedMember,c.initial_key_id AS confirmedKey,c.formation_id AS confirmedFormation,c.roster_commitment AS confirmedCommitment,c.confirmed_at AS confirmedAt FROM members m LEFT JOIN member_authorization_keys k ON k.member_id=m.member_id AND k.key_id=m.initial_key_id LEFT JOIN formation_confirmations c ON c.member_id=m.member_id ORDER BY m.member_id LIMIT 9");
  if(rows.length<2||rows.length>8||!rows.some(r=>r.memberID===meta.creatorMemberID)||
     meta.circleID!==this.#scope.circleID||meta.circleID===meta.formationID)throw Error("incoherent immutable roster or Circle scope");
  let confirmations=0;
  for(const row of rows){
   if(!isID(row.memberID)||!isID(row.initialKeyID)||row.algorithm!=="ed25519"||row.keyBytes!==32)throw Error("missing initial verification key");
   if(row.confirmedMember!==null){
    if(row.confirmedMember!==row.memberID||row.confirmedKey!==row.initialKeyID||row.confirmedFormation!==meta.formationID||row.confirmedCommitment!==meta.rosterCommitment||
       int(row.confirmedAt,F,E-1)>now)throw Error("incoherent formation confirmation");
    confirmations++;
   }
  }
  if(meta.formationOutcome==="pending"||meta.formationOutcome==="aborted"||meta.formationOutcome==="expired"){
   const pending=meta.formationOutcome==="pending",expectedState=pending?"pending":"closed",expectedKey=pending?"pending":"revoked";
   if(meta.circleState!==expectedState||meta.closedAt!==null||meta.finalHead!==null||
      meta.headSequence!=="0"||meta.retentionFloor!=="1"||meta.retainedMessageCount!==0||meta.retainedPayloadBytes!==0||
      confirmations>=rows.length||rows.some(r=>r.memberState!=="pending"||r.keyState!==expectedKey)||
      this.#one("SELECT count(*) AS n FROM member_authorization_keys").n!==rows.length||
      this.#rows("SELECT 1 AS found FROM messages LIMIT 1").length||
      this.#rows("SELECT 1 AS found FROM authorization_key_rotations LIMIT 1").length||
      this.#rows("SELECT 1 AS found FROM leave_receipts LIMIT 1").length||
      this.#rows("SELECT 1 AS found FROM push_subscriptions LIMIT 1").length)throw Error("incoherent preactivation state");
   if(meta.formationOutcome==="aborted"){
    if(!rows.some(r=>r.memberID===meta.formationAbortMemberID))throw Error("missing original aborter");
   }else if(meta.formationAbortMemberID!==null)throw Error("unexpected aborter");
  }else if(meta.formationOutcome==="activated"){
   if(confirmations!==rows.length||meta.formationAbortMemberID!==null||
      (meta.circleState==="active"&&rows.some(r=>r.memberState!=="active"||!["active","retired"].includes(r.keyState))))throw Error("incoherent activated formation");
  }else throw Error("unknown formation outcome");
  return {rows,rosterSize:rows.length,confirmationsReceived:confirmations};
 }
 #terminatePending(meta,outcome,aborter,now){
  if(meta.circleState!=="pending"||!["aborted","expired"].includes(outcome)||
   (outcome==="aborted"?(now>=meta.formationExpiresAt||!isID(aborter)):(now<meta.formationExpiresAt||aborter!==null)))throw Error("invalid terminal formation transition");
  this.#formationFacts(meta,now);
  this.#exec("UPDATE member_authorization_keys SET key_state='revoked' WHERE key_state='pending'");
  this.#exec("UPDATE circle_meta SET circle_state='closed',formation_outcome=?,formation_abort_member_id=? WHERE singleton=1 AND circle_state='pending'",outcome,aborter);
  const closed=this.#readMeta();
  if(closed?.formationOutcome!==outcome||closed.formationAbortMemberID!==aborter||marker(closed)!==marker(meta))throw Error("terminal formation failed");
  this.#formationFacts(closed,now);
  return closed;
 }
 #classify(meta,proof,op,member,now,formationSnapshot){
  if(!validProofTime(proof,now))return signatureExpired();
  if(formationOperation(op.kind))this.#assertFormationSnapshot(meta,formationSnapshot);
  if(meta.circleState==="pending"){
   this.#formationFacts(meta,now);
   if(now>=meta.formationExpiresAt){
    // Expiry is independent reconciliation, serialized before proof class.
    meta=this.#terminatePending(meta,"expired",null,now);
    member=this.#readMatchingKey(meta,proof);
    if(!member)throw Error("initial key disappeared at expiry");
   }else{
    if(!formationOperation(op.kind)||member.memberState!=="pending"||member.keyState!=="pending"||member.initialKeyID!==proof.keyID)
     return denied(403,"circlepost.authorization_key_inactive");
    if(op.kind==="provision"&&proof.memberID!==meta.creatorMemberID)return denied(403,"circlepost.member_not_authorized");
    return {kind:"eligible",authorizationClass:"pending-"+op.kind,meta};
   }
  }
  if(meta.circleState==="active"){
   // Independent due-deadline reconciliation inside the same qualified cut;
   // never expire or reveal rotation facts from an unverified request.
   this.#expireDueRotations(now);
   member=this.#readMatchingKey(meta,proof);
   if(!member)throw Error("verified key disappeared during reconciliation");
  }
  if(meta.circleState==="closed"){
   if(meta.formationOutcome!=="activated"){
    this.#formationFacts(meta,now);
    if(formationOperation(op.kind)&&member.initialKeyID===proof.keyID&&member.keyState==="revoked"&&
       now<=meta.formationExpiresAt+FORMATION_TERMINAL_GRACE&&(op.kind!=="provision"||proof.memberID===meta.creatorMemberID)&&
       this.#formationMatches(meta,op,formationSnapshot))
     return {kind:"eligible",authorizationClass:"formation-terminal-"+meta.formationOutcome+"-"+op.kind,meta};
    return denied(404,"circlepost.resource_not_found");
   }
   if(member.memberState==="departed"){
    const receipt=op.kind==="leave"?this.#leaveReceipt(meta,proof.memberID):null;
    if(receipt&&receipt.departedAt>now)throw Error("future committed departure");
    return receipt&&member.keyState==="revoked"&&receipt.keyID===proof.keyID&&now<receipt.receiptExpiresAt
     ?{kind:"eligible",authorizationClass:"leave-receipt",receipt}:denied(404,"circlepost.resource_not_found");
   }
   if(now>=retentionDeadline(meta.closedAt,this.#scope.offer))return denied(404,"circlepost.resource_not_found");
  }
  // Only the exact matching replacement key can confirm. Pending, expired
  // error-only and confirmed retry are separate authorization classes.
  if(meta.circleState==="active"&&op.kind==="rotation-confirm"&&member.memberState==="active"){
   if(proof.keyID!==op.newKeyID)return unauthorized();
   const r=this.#rotationRow(proof.memberID,op.newKeyID);
   if(r&&r.createdAt>now)throw Error("future committed rotation");
   if(r?.state==="pending"&&member.keyState==="pending"&&r.newState==="pending"&&r.oldState==="active"&&now<r.expiresAt)
    return {kind:"eligible",authorizationClass:"rotation-confirm-pending",rotation:r};
   if(r?.state==="expired"&&member.keyState==="expired"&&r.newState==="expired"&&now>=r.expiresAt)
    return {kind:"eligible",authorizationClass:"rotation-confirm-expired",rotation:r};
   if(r?.state==="confirmed"&&member.keyState==="active"&&r.newState==="active"&&r.oldState==="retired"&&r.confirmedAt<=now)
    return {kind:"eligible",authorizationClass:"rotation-confirm-retry",rotation:r};
   return denied(403,member.keyState==="active"?"circlepost.member_not_authorized":"circlepost.authorization_key_inactive");
  }
  if(member.memberState!=="active"||member.keyState!=="active")return denied(403,"circlepost.authorization_key_inactive");
  if(meta.circleState==="closed"&&!["head","fetch","leave"].includes(op.kind))return denied(410,"circlepost.circle_closed");
  if(meta.circleState!=="active"&&meta.circleState!=="closed")return denied(403,"circlepost.member_not_authorized");
  if(meta.circleState==="active"&&formationOperation(op.kind)){
   if(op.kind==="activate"&&member.initialKeyID!==proof.keyID)return denied(403,"circlepost.member_not_authorized");
   if(op.kind==="provision"&&(member.initialKeyID!==proof.keyID||proof.memberID!==meta.creatorMemberID))return denied(403,"circlepost.member_not_authorized");
   this.#formationFacts(meta,now);
   return {kind:"eligible",authorizationClass:"active-"+op.kind,meta};
  }
  return {kind:"eligible",authorizationClass:meta.circleState+"-"+op.kind};
 }
 // Pure metadata checks are constant-size. A restart separately reconciles
 // the authoritative suffix in bounded indexed metadata pages before service.
 #facts(m){
  const h=seq(m.headSequence),f=seq(m.retentionFloor,MAX_FLOOR);
  const count=int(m.retainedMessageCount,0,m.maxRetainedMessages),bytes=int(m.retainedPayloadBytes,0,m.maxRetainedPayloadBytes);
  if(f<1n||f>h+1n||BigInt(count)!==h-f+1n||bytes<count||
    BigInt(bytes)>BigInt(count)*65536n||(!count&&bytes!==0))throw Error("incoherent accounting");
  if(m.circleState==="closed"&&m.formationOutcome==="activated"&&(m.finalHead!==m.headSequence||int(m.closedAt,0,MAX_UTC_SECOND)>m.lastRetentionSecond))throw Error("incoherent closure");
  return {h,f,count,bytes};
 }
 #metadataAfter(cursor,limit){
  int(limit,1,STORAGE_BATCH_ROWS+1);
  const same=this.#rows(STORAGE_QUERIES.sameLength,cursor.length,cursor,limit);
  if(same.length===limit)return same;
  return same.concat(this.#rows(STORAGE_QUERIES.longer,cursor.length,limit-same.length));
 }
 // In-memory reconciliation cursor only; never reconstruct an authorization
 // or promote partial audit results. Exclusive native writer is assumed.
 #auditStep(m){
  const facts=this.#facts(m),tag=marker(m);
  if(this.#checked!==null){
   if(this.#checked!==tag)throw Error("unexpected log metadata mutation");
   return true;
  }
  if(this.#audit===null)this.#audit={tag,next:facts.f,last:-1,count:0,bytes:0n,cursor:"0"};
  const a=this.#audit;
  if(a.tag!==tag)throw Error("state changed during reconciliation");
  const rows=this.#metadataAfter(a.cursor,STORAGE_BATCH_ROWS+1);
  for(const row of rows.slice(0,STORAGE_BATCH_ROWS)){
   const n=seq(row.sequence),stored=int(row.storedAt,0,MAX_UTC_SECOND-m.retentionSeconds);
   if(n!==a.next||stored<a.last||stored>m.lastRetentionSecond)throw Error("invalid retained sequence/time");
   a.next++;a.cursor=row.sequence;a.last=stored;a.count++;a.bytes+=BigInt(int(row.bytes,1,65536));
   if(a.count>facts.count||a.bytes>BigInt(facts.bytes))throw Error("retained accounting mismatch");
  }
  if(rows.length>STORAGE_BATCH_ROWS)return false;
  if(a.count!==facts.count||a.bytes!==BigInt(facts.bytes)||a.next!==facts.h+1n)throw Error("retained suffix mismatch");
  this.#audit=null;this.#checked=tag;return true;
 }
 // One bounded audit cut without a request, so that the owner can finish the
 // restart audit before it admits a proof. Grants nothing: every admission
 // still checks the audited marker itself.
 reconcileStep(){
  if(!this.#initialized||this.#revoked||!this.#scope)return unavailable();
  return this.#cut(()=>{
   const m=this.#readMeta();
   if(!m)throw Error("missing Circle state");
   if(this.#sampleClock(m)===null)return unavailable();
   return {kind:this.#auditStep(m)?"reconciled":"reconciling"};
  });
 }
 // Scheduled cleanup without a request (CP-RT-001 §4): finishes the restart
 // audit and removes expired messages and nonces. `next` is the next second at
 // which something becomes due, `retire` says that the Circle may be over for
 // good, which only the namespace can finish. Grants nothing.
 cleanup(){
  if(!this.#initialized||this.#revoked||!this.#scope)return unavailable();
  return this.#drainedCut(()=>{
   const m=this.#readMeta();
   if(!m)throw Error("missing Circle state");
   const now=this.#sampleClock(m);
   if(now===null)return unavailable();
   this.#advanceTime(now);
   if(!this.#auditStep(m)||!this.#refreshRetention(m,now))return BACKLOG;
   this.#exec(STORAGE_QUERIES.pruneNonce,now,STORAGE_BATCH_ROWS);
   if(this.#rows(STORAGE_QUERIES.expiredNonce,now).length)return BACKLOG;
   const oldest=this.#rows("SELECT stored_at AS storedAt FROM messages ORDER BY stored_at LIMIT 1")[0];
   // A pending or never activated Circle ends with its formation window.
   const end=m.circleState==="active"?null:m.formationOutcome==="activated"
    ?retentionDeadline(m.closedAt,this.#scope.offer):m.formationExpiresAt+FORMATION_TERMINAL_GRACE+1;
   const due=[oldest&&oldest.storedAt+m.retentionSeconds,end].filter(t=>typeof t==="number");
   return {kind:"cleaned",now,next:due.length?Math.min(...due):null,retire:end!==null&&now>=end};
  });
 }
 #advanceTime(now){this.#exec("UPDATE circle_meta SET last_retention_second=? WHERE singleton=1",now);}
 async admitVerifiedRequest(token){
  if(!this.#initialized||this.#revoked||!this.#scope)return unavailable();
  // Only tokens minted by THIS store instance and execution are eligible.
  // Never accept a verified boolean, caller-chosen operation or copied token.
  if(arguments.length!==1||!token||typeof token!=="object"||!this.#verified.has(token)){
   if(token&&typeof token==="object"&&this.#verified.delete(token))takeVerifiedRequest(token);
   return unauthorized();
  }
  this.#verified.delete(token);
  const request=takeVerifiedRequest(token);
  if(!request||request.verificationMode!=="existing")return unauthorized();
  const scope=request.scope;
  // Formation operations are addressed only by FormationID; every other
  // operation only by the Provider-assigned CircleID.
  if(!this.#routeScope(scope)||Object.hasOwn(scope,"formationID")!==formationOperation(request.route.kind))return unauthorized();
  if(!["head","fetch","append","leave","rotation-register","rotation-confirm","activate","abort","provision","push-register","push-unregister"].includes(request.route.kind))return unavailable();
  let op;try{op=cloneOperation({...request.route,messageID:request.messageID,payload:request.body});}catch{return denied(400,"circlepost.invalid_request");}
  const proof=Object.freeze({...scope,nonce:request.nonce,createdAt:request.createdAt,expiresAt:request.expiresAt,publicKey:new Uint8Array(request.publicKey)});
  let formationSnapshot;
  if(formationOperation(op.kind)){
   try{formationSnapshot=await this.#prepareFormation();}
   catch{this.revokeExecution();return unavailable();}
   if(this.#revoked)return unavailable();
  }
  const result=this.#drainedCut(()=>{
   const meta=this.#readMeta(),member=this.#readMatchingKey(meta,proof);
   if(!member)return unauthorized();
   const now=this.#sampleClock(meta);
   if(now===null)return unavailable();
   this.#advanceTime(now);
   const eligible=this.#classify(meta,proof,op,member,now,formationSnapshot);if(eligible.kind!=="eligible")return eligible;
   if(!this.#auditStep(eligible.meta??meta))return unavailable();
   const w=this.#one("SELECT minute_bucket AS minute,data_count AS data,control_count AS control,day_bucket AS day,new_appends AS appends FROM member_resource_windows WHERE member_id=?",proof.memberID);
   const minute=Math.floor(now/60),day=Math.floor(now/86400);
   int(w.minute,0,minute);int(w.day,0,day);
   int(w.data,0,meta.dataRequestsPerMemberPerMinute);int(w.control,0,meta.controlRequestsPerMemberPerMinute);int(w.appends,0,meta.newAppendsPerMemberPerDay);
   // Inclusive proof retention: expire < now, never <= now. Bounded cleanup
   // uses the integer expiry index; a backlog is availability denial, not eviction.
   this.#exec(STORAGE_QUERIES.pruneNonce,now,STORAGE_BATCH_ROWS);
   if(this.#rows(STORAGE_QUERIES.expiredNonce,now).length)return BACKLOG;
   if(this.#rows("SELECT 1 AS found FROM request_nonces WHERE member_id=? AND key_id=? AND nonce=?",proof.memberID,proof.keyID,proof.nonce).length)return denied(401,"circlepost.nonce_replayed");
   const data=w.minute===minute?w.data:0,control=w.minute===minute?w.control:0;
   const controlLane=controlOperation(op.kind);
   if((controlLane?control:data)>=(controlLane?meta.controlRequestsPerMemberPerMinute:meta.dataRequestsPerMemberPerMinute))return denied(429,"circlepost.rate_limited",{retryAfter:60-now%60});
   this.#exec("INSERT INTO request_nonces(member_id,key_id,nonce,expires_at,consumed_at) VALUES (?,?,?,?,?)",proof.memberID,proof.keyID,proof.nonce,proof.expiresAt,now);
   this.#exec("UPDATE member_resource_windows SET minute_bucket=?,data_count=?,control_count=? WHERE member_id=?",minute,data+(controlLane?0:1),control+(controlLane?1:0),proof.memberID);
   return {kind:"admitted",authorizationClass:eligible.authorizationClass};
  });
  if(result.kind!=="admitted")return result;
  if(this.#revoked)return unavailable();
  const grant=Object.freeze({});this.#grants.set(grant,{proof,operation:op,authorizationClass:result.authorizationClass,formationSnapshot});return {kind:"admitted",grant};
 }
 #takeGrant(grant,kind){
  if(!grant||typeof grant!=="object")return null;
  const r=this.#grants.get(grant);if(!r)return null;
  this.#grants.delete(grant);return r.operation.kind===kind?r:null;
 }
 #currentOperation(record){
  const meta=this.#readMeta(),member=this.#readMatchingKey(meta,record.proof);
  if(!member)return {denial:unauthorized()};
  const now=this.#sampleClock(meta);
  if(now===null)return {denial:unavailable()};
  this.#advanceTime(now);
  const eligible=this.#classify(meta,record.proof,record.operation,member,now,record.formationSnapshot);
  if(eligible.kind!=="eligible")return {denial:eligible};
  if(record.authorizationClass!==eligible.authorizationClass)return {denial:denied(403,"circlepost.member_not_authorized")};
  const currentMeta=eligible.meta??meta;
  if(!this.#auditStep(currentMeta))return {denial:unavailable()};
  // Leave and earned receipt do not read payload or expose a live floor.
  // Never gate urgent terminal closure on draining expired message batches.
  // Scheduled independent cleanup remains mandatory (C04).
  if(controlOperation(record.operation.kind))return {meta:currentMeta,now,receipt:eligible.receipt,rotation:eligible.rotation};
  const refreshed=this.#refreshRetention(currentMeta,now);
  return refreshed?{meta:refreshed,now}:{denial:BACKLOG};
 }
 #refreshRetention(m,now){
  const {h,f}=this.#facts(m);
  const cutoff=now-m.retentionSeconds;
  if(cutoff<0||!this.#rows(STORAGE_QUERIES.expiredMessage,cutoff).length)return this.#readMeta();
  // Walk only the leading rows (indexed order), never load the retained log.
  const cursor=(f-1n).toString(),rows=this.#metadataAfter(cursor,STORAGE_BATCH_ROWS);
  let next=f,last=-1,deleted=0,bytes=0;
  for(const row of rows){
   const n=seq(row.sequence),stored=int(row.storedAt,0,MAX_UTC_SECOND-m.retentionSeconds);
   if(n!==next||stored<last||stored>now)throw Error("invalid prefix");
   if(stored>cutoff)break;
   this.#exec("DELETE FROM messages WHERE sequence=?",row.sequence);
   next++;deleted++;bytes+=int(row.bytes,1,65536);last=stored;
  }
  if(next>h+1n)throw Error("floor overflow");
  if(deleted)this.#exec("UPDATE circle_meta SET retention_floor=? WHERE singleton=1",next.toString());
  const refreshed=this.#readMeta();
  if(refreshed.retainedMessageCount!==m.retainedMessageCount-deleted||refreshed.retainedPayloadBytes!==m.retainedPayloadBytes-bytes)throw Error("expiry accounting mismatch");
  this.#facts(refreshed);this.#checked=marker(refreshed);
  // No read/append result until all expired rows are logically inaccessible.
  // An expired row after a live row is corruption, not permission to skip it.
  const left=this.#rows("SELECT sequence FROM messages WHERE stored_at<=? ORDER BY stored_at LIMIT 1",cutoff);
  if(left.length){
   if(deleted!==STORAGE_BATCH_ROWS)throw Error("expired row outside prefix");
   return null;
  }
  return refreshed;
 }
 // The sole completion entry point dispatches the admitted operation.
 // Caller cannot substitute kind, target, ID, bytes or snapshot arguments.
 // A known-loss/clock event before output suppresses the response even
 // after a native commit. Lost output is NOT proof that commit failed.
 async execute(grant){
  if(this.#revoked)return responseFor(unavailable());
  const r=grant&&typeof grant==="object"?this.#grants.get(grant):null;
  if(!r||arguments.length!==1){
   if(r)this.#grants.delete(grant);
   return responseFor(unauthorized());
  }
  let result;
  try{
   switch(r.operation.kind){
    case "head":result=this.#head(grant);break;
    case "fetch":result=this.#fetch(grant);break;
    case "append":result=await this.#append(grant);break;
    case "leave":result=this.#leave(grant);break;
    case "rotation-register":result=this.#registerRotation(grant);break;
    case "rotation-confirm":result=this.#confirmRotation(grant);break;
    case "activate":result=this.#formationCommand(grant,"activate");break;
    case "abort":result=this.#formationCommand(grant,"abort");break;
    case "provision":result=this.#formationCommand(grant,"provision");break;
    case "push-register":case "push-unregister":result=this.#unsupportedPush(grant,r.operation.kind);break;
    default:throw Error("invalid admitted operation");
   }
   if(this.#revoked||this.#sampleClock(null)===null)return responseFor(unavailable());
   return responseFor(result);
  }catch{this.revokeExecution();return responseFor(unavailable());}
 }
 async handleExistingRequest(raw){
  const verified=await this.verifyRequest(raw);
  if(verified.kind!=="verified-request")return responseFor(verified);
  const admitted=await this.admitVerifiedRequest(verified.token);
  if(admitted.kind!=="admitted")return responseFor(admitted);
  return this.execute(admitted.grant);
 }
 #formationResponse(meta,now,status){
  const facts=this.#formationFacts(meta,now);
  return {kind:"formation",status,circleID:meta.circleID,state:meta.circleState,rosterCommitment:meta.rosterCommitment,
   rosterSize:facts.rosterSize,confirmationsReceived:facts.confirmationsReceived,formationID:meta.formationID,
   expiresAt:meta.formationExpiresAt,formationOutcome:meta.formationOutcome};
 }
 #formationCommand(grant,kind){
  if(this.#revoked)return unavailable();
  const r=this.#takeGrant(grant,kind);if(!r)return unauthorized();
  return this.#cut(()=>{
   const c=this.#currentOperation(r);if(c.denial)return c.denial;
   const m=c.meta,now=c.now;
   if(kind==="provision"){
    // Never use submitted key material as authority; creator/initial key
    // and current/terminal class have already been rechecked at both cuts.
    // Malformed representation is 400. A different canonical closed-shape
    // body from an authorized live creator is 409, not a fresh admission.
    if(!r.operation.canonicalShape)return denied(400,"circlepost.invalid_request");
    if(!this.#formationMatches(m,r.operation,r.formationSnapshot))return denied(409,"circlepost.circle_conflict");
    if(m.circleState!=="closed")return this.#formationResponse(m,now,200);
   }else{
    if(!r.operation.binding)return denied(400,"circlepost.invalid_request");
    if(!this.#formationMatches(m,r.operation,r.formationSnapshot))return denied(409,"circlepost.roster_commitment_conflict");
   }
   if(m.circleState==="closed"){
    if(m.formationOutcome==="aborted"&&kind==="abort"&&m.formationAbortMemberID===r.proof.memberID)
     return this.#formationResponse(m,now,200);
    if(m.formationOutcome==="aborted")return denied(410,"circlepost.formation_aborted");
    if(m.formationOutcome==="expired")return denied(410,"circlepost.formation_expired");
    throw Error("unexpected terminal formation class");
   }
   if(m.circleState==="active"){
    if(kind==="abort")return denied(409,"circlepost.formation_already_active");
    return this.#formationResponse(m,now,200);
   }
   if(m.circleState!=="pending"||now>=m.formationExpiresAt)throw Error("unqualified pending operation");
   if(kind==="abort")return this.#formationResponse(this.#terminatePending(m,"aborted",r.proof.memberID,now),now,200);
   const before=this.#formationFacts(m,now);
   const own=before.rows.find(x=>x.memberID===r.proof.memberID);
   if(!own||own.initialKeyID!==r.proof.keyID)throw Error("missing own initial membership");
   if(own.confirmedMember!==null)return this.#formationResponse(m,now,202);
   this.#exec("INSERT INTO formation_confirmations(member_id,initial_key_id,formation_id,roster_commitment,confirmed_at) VALUES (?,?,?,?,?)",r.proof.memberID,r.proof.keyID,m.formationID,m.rosterCommitment,now);
   if(before.confirmationsReceived+1===before.rosterSize){
    // Final confirmation, every initial key and member, and active state
    // are one native transaction. Never expose a full pending count.
    this.#exec("UPDATE member_authorization_keys SET key_state='active',activated_at=? WHERE key_state='pending'",String(now));
    this.#exec("UPDATE members SET member_state='active' WHERE member_state='pending'");
    this.#exec("UPDATE circle_meta SET circle_state='active',formation_outcome='activated' WHERE singleton=1 AND circle_state='pending'");
    const active=this.#readMeta();
    if(active.circleState!=="active"||active.formationOutcome!=="activated"||
       this.#one("SELECT count(*) AS n FROM members WHERE member_state='active'").n!==before.rosterSize||
       this.#one("SELECT count(*) AS n FROM member_authorization_keys WHERE key_state='active'").n!==before.rosterSize||
       marker(active)!==marker(m))throw Error("final activation failed");
    return this.#formationResponse(active,now,200);
   }
   const response=this.#formationResponse(this.#readMeta(),now,202);
   if(response.confirmationsReceived!==before.confirmationsReceived+1)throw Error("activation count mismatch");
   return response;
  });
 }
 #rotationResponse(r,status){
  if(!r||!["pending","confirmed"].includes(r.state))throw Error("invalid success rotation");
  return {kind:"rotation",status,memberID:r.memberID,oldKeyID:r.oldKeyID,newKeyID:r.newKeyID,state:r.state,createdAt:r.createdAt,expiresAt:r.expiresAt,confirmedAt:r.confirmedAt};
 }
 #registerRotation(grant){
  if(this.#revoked)return unavailable();
  const r=this.#takeGrant(grant,"rotation-register");if(!r)return unauthorized();
  return this.#cut(()=>{
   const c=this.#currentOperation(r);if(c.denial)return c.denial;
   const memberID=r.proof.memberID,newKeyID=r.operation.newKeyID,oldKeyID=r.proof.keyID;
   // All representation/semantic checks are after scoped proof/lane and
   // operation eligibility. No state-specific response on invalid key bytes.
   const decoded=decodeRotationBody(r.operation.body);if(decoded.kind!=="valid-key")return decoded;
   const key=decoded.key,existing=this.#rotationRow(memberID,newKeyID);
   if(existing?.state==="pending"&&existing.oldKeyID===oldKeyID&&bytesEqual(existing.publicKey,key)){
    if(existing.newState!=="pending"||existing.oldState!=="active"||c.now>=existing.expiresAt)throw Error("incoherent pending retry");
    return this.#rotationResponse(existing,200);
   }
   if(this.#rows("SELECT 1 AS found FROM member_authorization_keys WHERE member_id=? AND key_id=? LIMIT 1",memberID,newKeyID).length||
      this.#rows("SELECT 1 AS found FROM member_authorization_keys WHERE public_key=? LIMIT 1",key).length)
    return denied(409,"circlepost.authorization_key_rotation_conflict");
   if(this.#rows("SELECT 1 AS found FROM authorization_key_rotations WHERE member_id=? AND rotation_state='pending' LIMIT 1",memberID).length)
    return denied(409,"circlepost.authorization_key_rotation_pending");
   const used=int(this.#one("SELECT count(*) AS n FROM member_authorization_keys WHERE member_id=?",memberID).n,1,MAX_LIFETIME_KEYS);
   if(used===MAX_LIFETIME_KEYS)return denied(409,"circlepost.key_budget_exhausted");
   if(c.now>MAX_UTC_SECOND-ROTATION_SECONDS)return unavailable();
   this.#exec("INSERT INTO member_authorization_keys(member_id,key_id,algorithm,public_key,key_state,registered_at) VALUES (?,?,'ed25519',?,'pending',?)",memberID,newKeyID,key,String(c.now));
   this.#exec("INSERT INTO authorization_key_rotations(member_id,new_key_id,old_key_id,rotation_state,created_at,expires_at) VALUES (?,?,?,'pending',?,?)",memberID,newKeyID,oldKeyID,String(c.now),String(c.now+ROTATION_SECONDS));
   const next=this.#rotationRow(memberID,newKeyID);
   if(next?.state!=="pending"||next.oldState!=="active"||next.newState!=="pending"||next.oldKeyID!==oldKeyID||!bytesEqual(next.publicKey,key)||
    next.createdAt!==c.now||int(this.#one("SELECT count(*) AS n FROM member_authorization_keys WHERE member_id=?",memberID).n,1,MAX_LIFETIME_KEYS)!==used+1)throw Error("rotation registration failed");
   return this.#rotationResponse(next,201);
  });
 }
 #confirmRotation(grant){
  if(this.#revoked)return unavailable();
  const r=this.#takeGrant(grant,"rotation-confirm");if(!r)return unauthorized();
  return this.#cut(()=>{
   const c=this.#currentOperation(r);if(c.denial)return c.denial;
   const row=c.rotation;
   if(!row||row.newKeyID!==r.proof.keyID||row.memberID!==r.proof.memberID)throw Error("missing rotation confirmation binding");
   if(r.authorizationClass==="rotation-confirm-expired")return denied(410,"circlepost.authorization_key_rotation_expired");
   if(r.authorizationClass==="rotation-confirm-retry")return this.#rotationResponse(row,200);
   if(r.authorizationClass!=="rotation-confirm-pending"||row.oldState!=="active"||row.newState!=="pending"||c.now>=row.expiresAt)throw Error("incoherent confirmation class");
   // Unique active-key index forces retirement before activation. Both
   // changes and the exact confirmation time commit together, or none do.
   this.#exec("UPDATE member_authorization_keys SET key_state='retired',retired_at=? WHERE member_id=? AND key_id=? AND key_state='active'",String(c.now),row.memberID,row.oldKeyID);
   this.#exec("UPDATE member_authorization_keys SET key_state='active',activated_at=? WHERE member_id=? AND key_id=? AND key_state='pending'",String(c.now),row.memberID,row.newKeyID);
   this.#exec("UPDATE authorization_key_rotations SET rotation_state='confirmed',confirmed_at=? WHERE member_id=? AND new_key_id=? AND rotation_state='pending'",String(c.now),row.memberID,row.newKeyID);
   const next=this.#rotationRow(row.memberID,row.newKeyID);
   if(next?.state!=="confirmed"||next.newState!=="active"||next.oldState!=="retired"||next.confirmedAt!==c.now||
    this.#one("SELECT count(*) AS n FROM member_authorization_keys WHERE member_id=? AND key_state='active'",row.memberID).n!==1)throw Error("rotation confirmation failed");
   return this.#rotationResponse(next,200);
  });
 }
 #receiptResponse(meta,memberID,receipt){
  return {kind:"leave",status:200,circleID:meta.circleID,memberID,state:"closed",closedAt:meta.closedAt,finalHead:meta.finalHead,departedAt:receipt.departedAt,receiptExpiresAt:receipt.receiptExpiresAt};
 }
 #leave(grant){
  if(this.#revoked)return unavailable();
  const r=this.#takeGrant(grant,"leave");if(!r)return unauthorized();
  return this.#cut(()=>{
   const c=this.#currentOperation(r);if(c.denial)return c.denial;
   const m=c.meta,now=c.now,memberID=r.proof.memberID,keyID=r.proof.keyID;
   if(c.receipt)return this.#receiptResponse(m,memberID,c.receipt);
   // No new promise past the exact representable horizon. Existing earned
   // receipts do not require a NEW receipt or retention deadline.
   if(now>MAX_UTC_SECOND-LEAVE_RECEIPT_SECONDS)return unavailable();
   if(m.circleState==="active"&&now>MAX_UTC_SECOND-m.retentionSeconds)return unavailable();
   if(this.#rows("SELECT 1 AS found FROM leave_receipts WHERE member_id=?",memberID).length)throw Error("receipt already exists for current member");
   if(m.circleState==="active"){
    // Bounded Circle-local rows only: max 8 Members, 64 keys/member, one
    // pending rotation and one subscription/member. First Leave is the
    // terminal serialization point; head is never incremented.
    this.#exec("UPDATE circle_meta SET circle_state='closed',closed_at=?,final_head=head_sequence WHERE singleton=1",now);
    this.#exec("UPDATE member_authorization_keys SET key_state='revoked' WHERE (member_id,key_id) IN (SELECT member_id,new_key_id FROM authorization_key_rotations WHERE rotation_state='pending')");
    this.#exec("UPDATE authorization_key_rotations SET rotation_state='cancelled' WHERE rotation_state='pending'");
    this.#exec("DELETE FROM push_subscriptions");
   }
   this.#exec("UPDATE members SET member_state='departed' WHERE member_id=?",memberID);
   this.#exec("UPDATE member_authorization_keys SET key_state='revoked' WHERE member_id=?",memberID);
   this.#exec("INSERT INTO leave_receipts(member_id,authorizing_key_id,departed_at,receipt_expires_at) VALUES (?,?,?,?)",memberID,keyID,now,now+LEAVE_RECEIPT_SECONDS);
   const updated=this.#readMeta(),receipt=this.#leaveReceipt(updated,memberID);
   this.#facts(updated);
   if(updated.circleState!=="closed"||updated.formationOutcome!=="activated"||
    updated.closedAt!==(m.circleState==="active"?now:m.closedAt)||updated.finalHead!==m.headSequence||
    marker(updated)!==marker(m)||!receipt||receipt.keyID!==keyID||
    this.#one("SELECT member_state AS state FROM members WHERE member_id=?",memberID).state!=="departed"||
    this.#rows("SELECT 1 AS found FROM member_authorization_keys WHERE member_id=? AND key_state<>'revoked' LIMIT 1",memberID).length||
    this.#rows("SELECT 1 AS found FROM authorization_key_rotations WHERE rotation_state='pending' LIMIT 1").length||
    this.#rows("SELECT 1 AS found FROM push_subscriptions LIMIT 1").length)throw Error("incoherent terminal closure");
   return this.#receiptResponse(updated,memberID,receipt);
  });
 }
 #head(grant){
  if(this.#revoked)return unavailable();
  const r=this.#takeGrant(grant,"head");if(!r)return unauthorized();
  return this.#drainedCut(()=>{
   const c=this.#currentOperation(r);if(c.denial)return c.denial;const m=c.meta;
   const body={state:m.circleState,head:m.headSequence,retentionFloor:m.retentionFloor,minimumRetentionSeconds:m.retentionSeconds};
   if(m.circleState==="closed")body.closedAt=m.closedAt;
   return {kind:"head",status:200,...body};
  });
 }
 // CP-0001 §7.8: every applicable denial, including the operation recheck,
 // comes before the statement that Push is not offered.
 #unsupportedPush(grant,kind){
  if(this.#revoked)return unavailable();
  const r=this.#takeGrant(grant,kind);if(!r)return unauthorized();
  return this.#drainedCut(()=>this.#currentOperation(r).denial??denied(501,"circlepost.feature_unavailable"));
 }
 #fetch(grant){
  if(this.#revoked)return unavailable();
  const r=this.#takeGrant(grant,"fetch");if(!r)return unauthorized();
  return this.#drainedCut(()=>{
   const c=this.#currentOperation(r);if(c.denial)return c.denial;const m=c.meta,op=r.operation;
   const h=seq(m.headSequence),f=seq(m.retentionFloor,MAX_FLOOR),after=seq(op.after,MAX_FLOOR);
   if(after>h)return denied(400,"circlepost.cursor_ahead");
   if(after+1n<f)return denied(410,"circlepost.cursor_expired",{requestedCursor:op.after,retentionFloor:m.retentionFloor,head:m.headSequence});
   // First read bounded metadata; fetch BLOBs only for the selected prefix.
   const metadata=this.#metadataAfter(op.after,op.pageLimit);
   if(BigInt(metadata.length)!==(h-after<BigInt(op.pageLimit)?h-after:BigInt(op.pageLimit)))throw Error("missing retained snapshot metadata");
   const messages=[];let total=0,expected=after+1n,last=-1;
   for(const row of metadata){
    const n=seq(row.sequence),size=int(row.bytes,1,65536),stored=int(row.storedAt,0,MAX_UTC_SECOND-m.retentionSeconds);
    if(n!==expected||stored<last||stored>c.now||stored+m.retentionSeconds<=c.now)throw Error("invalid snapshot");
    if(total+size>MAX_PAGE_BYTES)break;
    const record=this.#one("SELECT sender_member_id AS senderMemberID,message_id AS messageID,payload FROM messages WHERE sequence=?",row.sequence);
    const payload=asBytes(record.payload);if(payload.length!==size)throw Error("payload accounting mismatch");
    issued(record.messageID);
    if(typeof record.senderMemberID!=="string"||record.senderMemberID.length!==22||!ID.test(record.senderMemberID))throw Error("invalid stored sender");
    messages.push({sequence:row.sequence,senderMemberID:record.senderMemberID,messageID:record.messageID,payload,storedAt:stored});
    expected++;total+=size;last=stored;
   }
   if(after<h&&!messages.length)throw Error("missing snapshot row");
   const nextCursor=(expected-1n).toString();
   const hasMore=expected-1n<h;
   const body={kind:"fetch",status:200,stateAtRead:m.circleState,headAtRead:m.headSequence,retentionFloorAtRead:m.retentionFloor,messages,nextCursor,hasMore};
   if(m.circleState==="closed")body.closedAt=m.closedAt;
   return body;
  });
 }
 #capacityDelay(m,now,incoming){
  const shortBytes=BigInt(m.retainedPayloadBytes)+BigInt(incoming)-BigInt(m.maxRetainedPayloadBytes);
  const shortRows=m.retainedMessageCount===m.maxRetainedMessages?1:0;
  if(shortBytes<=0n&&!shortRows)return 0;
  // At most incoming <=65536 missing bytes and one missing row; the
  // exact sufficient prefix is therefore at most 65536 metadata rows, NOT
  // the configured suffix length. Compute the earliest sufficient expiry in
  // native SQL, returning only one row, without loading payload BLOBs into JS.
  // C04 still qualifies worst-case CPU/I/O for this explicit bound.
  const need=Math.max(shortRows,Number(shortBytes>0n?shortBytes:0n));
  int(need,1,65536);
  const cursor=(seq(m.retentionFloor,MAX_FLOOR)-1n).toString();
  const result=this.#one(STORAGE_QUERIES.capacityPrefix,cursor.length,cursor,need,cursor.length,need,Number(shortBytes>0n?shortBytes:0n),shortRows);
  const n=int(result.n,1,need);
  if(seq(result.sequence)!==seq(m.retentionFloor,MAX_FLOOR)+BigInt(n)-1n||int(result.freed,1,4294967296)<Number(shortBytes))throw Error("invalid capacity prefix");
  const stored=int(result.storedAt,0,MAX_UTC_SECOND-m.retentionSeconds);
  if(stored>now||stored+m.retentionSeconds<=now)throw Error("invalid capacity time");
  return stored+m.retentionSeconds-now;
 }
 async #append(grant){
  if(this.#revoked)return unavailable();
  const r=this.#takeGrant(grant,"append");if(!r)return unauthorized();
  const op=r.operation,payload=op.payload;
  let digest;try{digest=base64url(new Uint8Array(await crypto.subtle.digest("SHA-256",payload)));}catch{this.revokeExecution();return unavailable();}
  return this.#drainedCut(()=>{
   const c=this.#currentOperation(r);if(c.denial)return c.denial;const m=c.meta,now=c.now;
   const existing=this.#rows("SELECT sequence,payload,payload_sha256 AS digest,stored_at AS storedAt FROM messages WHERE sender_member_id=? AND message_id=?",r.proof.memberID,op.messageID);
   if(existing.length>1)throw Error("duplicate MessageID");
   if(existing.length){
    const row=existing[0];
    if(!bytesEqual(asBytes(row.payload),payload)||seq(op.atHead)!==seq(row.sequence)-1n)return denied(409,"circlepost.message_id_conflict");
    if(row.digest!==digest)throw Error("incoherent retained digest");
    return {kind:"append-retry",status:200,messageID:op.messageID,sequence:row.sequence,payloadDigest:{algorithm:"sha-256",value:digest},storedAt:isoSecond(row.storedAt)};
   }
   const t=issued(op.messageID);
   if(t>now+FUTURE_CREATED_SECONDS)return denied(400,"circlepost.invalid_request");
   if(now>=t+FIRST_ADMISSION_SECONDS)return denied(410,"circlepost.message_id_expired");
   const head=seq(m.headSequence),predecessor=seq(op.atHead);
   if(predecessor<head)return denied(409,"circlepost.head_changed");
   if(predecessor>head)return denied(400,"circlepost.invalid_request");
   // Retained exact retries are already classified; only new admissions
   // promise another retention window or assign a new sequence.
   if(head>=MAX_SEQUENCE||now>MAX_UTC_SECOND-m.retentionSeconds)return unavailable();
   const u=this.#one("SELECT day_bucket AS day,new_appends AS appends FROM member_resource_windows WHERE member_id=?",r.proof.memberID);
   const day=Math.floor(now/86400);int(u.day,0,day);int(u.appends,0,m.newAppendsPerMemberPerDay);
   const used=u.day===day?u.appends:0,dailyDelay=used>=m.newAppendsPerMemberPerDay?86400-now%86400:0;
   const storageDelay=this.#capacityDelay(m,now,payload.length);
   if(storageDelay||dailyDelay)return denied(429,storageDelay?"circlepost.circle_capacity":"circlepost.rate_limited",{retryAfter:Math.max(storageDelay,dailyDelay)});
   const next=(head+1n).toString();
   this.#exec("UPDATE member_resource_windows SET day_bucket=?,new_appends=? WHERE member_id=?",day,used+1,r.proof.memberID);
   this.#exec("INSERT INTO messages(sequence,sender_member_id,message_id,payload,payload_sha256,stored_at) VALUES (?,?,?,?,?,?)",next,r.proof.memberID,op.messageID,payload,digest,now);
   this.#exec("UPDATE circle_meta SET head_sequence=? WHERE singleton=1",next);
   const updated=this.#readMeta();this.#facts(updated);
   if(updated.headSequence!==next||updated.retentionFloor!==m.retentionFloor||updated.retainedMessageCount!==m.retainedMessageCount+1||updated.retainedPayloadBytes!==m.retainedPayloadBytes+payload.length)throw Error("append accounting mismatch");
   this.#checked=marker(updated);
   return {kind:"append",status:201,messageID:op.messageID,sequence:next,payloadDigest:{algorithm:"sha-256",value:digest},storedAt:isoSecond(now)};
  });
 }
}
