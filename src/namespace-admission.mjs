// C03.4A/B1 local namespace coordinator. One per origin.
// The coordinator holds only CURRENT records: FormationID -> provider-generated
// CircleID and a reservation phase. No tombstone, no lifetime ledger and no
// permanent per-ID record (CP-RL-001 §6, CP-FP-001 §6.1/§6.3). No MemberID,
// key, request bytes, roster, payload or per-operation ticket in persistent
// namespace storage. Private internal first-provision entry only.
import {validateServiceOffer,MAX_UTC_SECOND} from "./service-offer.mjs";
import {prepareFirstProvision,checkPreparedFirst,firstUnavailable,firstUnauthorized} from "./first-provision.mjs";
const VERSION="cda-draft21-e04-c034-namespace-v1";
const ID=/^[A-Za-z0-9_-]{21}[AQgw]$/;
const MAX=Number.MAX_SAFE_INTEGER;
export const NAMESPACE_AUDIT_BATCH=128;
// A CSPRNG collision with a current record is drawn again; repeated
// collisions mean a broken generator, never permission to reuse an ID.
export const CIRCLE_ID_ATTEMPTS=4;
const ID_CHECK=c=>"length("+c+")=22 AND "+c+" NOT GLOB '*[^A-Za-z0-9_-]*' AND substr("+c+",22,1) IN ('A','Q','g','w')";
const SCHEMA=[
 "CREATE TABLE namespace_meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version TEXT NOT NULL,offer_json TEXT NOT NULL,catalog_sql TEXT NOT NULL,max_live INTEGER NOT NULL CHECK(typeof(max_live)='integer' AND max_live BETWEEN 1 AND 9007199254740991),live_count INTEGER NOT NULL DEFAULT 0 CHECK(typeof(live_count)='integer' AND live_count BETWEEN 0 AND max_live),last_second INTEGER NOT NULL CHECK(typeof(last_second)='integer' AND last_second BETWEEN 0 AND 253402300799))",
 "CREATE TABLE circle_records(formation_id TEXT PRIMARY KEY NOT NULL CHECK("+ID_CHECK("formation_id")+"),circle_id TEXT NOT NULL UNIQUE CHECK("+ID_CHECK("circle_id")+"),phase TEXT NOT NULL CHECK(phase IN ('reserved','committed')))",
 "CREATE TRIGGER record_insert_reserved BEFORE INSERT ON circle_records WHEN NEW.phase<>'reserved' BEGIN SELECT RAISE(ABORT,'first record must be reserved'); END",
 "CREATE TRIGGER record_transition BEFORE UPDATE ON circle_records WHEN NEW.formation_id IS NOT OLD.formation_id OR NEW.circle_id IS NOT OLD.circle_id OR NOT (OLD.phase='reserved' AND NEW.phase='committed') BEGIN SELECT RAISE(ABORT,'invalid record transition'); END",
 // Only a committed record is released, and only by qualified retirement.
 // An uncertain reservation keeps its live slot; no refund, no recycling.
 "CREATE TRIGGER record_delete_committed BEFORE DELETE ON circle_records WHEN OLD.phase<>'committed' BEGIN SELECT RAISE(ABORT,'uncertain reservation cannot be released'); END",
 "CREATE TRIGGER record_count_insert AFTER INSERT ON circle_records BEGIN UPDATE namespace_meta SET live_count=live_count+1 WHERE singleton=1; END",
 "CREATE TRIGGER record_count_delete AFTER DELETE ON circle_records BEGIN UPDATE namespace_meta SET live_count=live_count-1 WHERE singleton=1; END",
 "CREATE TRIGGER namespace_pin_immutable BEFORE UPDATE ON namespace_meta WHEN NEW.singleton IS NOT OLD.singleton OR NEW.version IS NOT OLD.version OR NEW.offer_json IS NOT OLD.offer_json OR NEW.catalog_sql IS NOT OLD.catalog_sql OR NEW.max_live IS NOT OLD.max_live OR NEW.last_second<OLD.last_second BEGIN SELECT RAISE(ABORT,'immutable namespace pin or regression'); END",
 "CREATE TRIGGER namespace_pin_no_delete BEFORE DELETE ON namespace_meta BEGIN SELECT RAISE(ABORT,'permanent namespace pin'); END"
].join(";\n")+";";
// CP-CA-001 client admission (candidate optional profile): the spent-token
// set and the newCirclesPerHour window, created at genesis only when the
// origin offers admission, so the pinned catalog covers them. Neither table
// names a credential, a MemberID or a CircleID.
const ADMISSION_SCHEMA=[
 "CREATE TABLE admission_spent_tokens(token_key_id BLOB NOT NULL CHECK(length(token_key_id)=32),nonce BLOB NOT NULL CHECK(length(nonce)=32),expires_at INTEGER NOT NULL,PRIMARY KEY(token_key_id,nonce)) WITHOUT ROWID",
 "CREATE TABLE admission_provision_hours(hour INTEGER PRIMARY KEY NOT NULL,admitted INTEGER NOT NULL CHECK(admitted>=0))"
].join(";\n")+";";
const admissionRequired=()=>Object.freeze({kind:"denied",status:403,code:"circlepost.admission_required"});
const rows=(storage,q,...a)=>storage.sql.exec(q,...a).toArray();
function one(storage,q,...a){const r=rows(storage,q,...a);if(r.length!==1)throw Error("namespace cardinality");return r[0];}
const catalog=storage=>JSON.stringify(rows(storage,"SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND name NOT GLOB '_cf_*' ORDER BY type,name"));
const tables=storage=>rows(storage,"SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT GLOB '_cf_*' ORDER BY name").map(r=>r.name);
const isID=v=>typeof v==="string"&&v.length===22&&ID.test(v);
const int=(v,lo=0,hi=MAX)=>{if(!Number.isSafeInteger(v)||v<lo||v>hi)throw Error("namespace integer");return v;};
const tag=m=>JSON.stringify([m.live_count]);
function base64url(bytes){
 let binary="";for(const b of bytes)binary+=String.fromCharCode(b);
 return btoa(binary).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
}
// Provider-assigned CircleID: 16 CSPRNG octets, canonical unpadded base64url, not
// derived from any request field. Production uses WebCrypto.
export function generateCircleID(){
 const raw=new Uint8Array(16);crypto.getRandomValues(raw);
 return base64url(raw);
}
function clockSecond(clock){
 const s=clock();
 if(s?.trustworthy!==true||s.executionQualified!==true)throw Error("unqualified namespace clock/execution");
 return int(s.now,0,MAX_UTC_SECOND);
}
// Explicit operator-only fresh-origin genesis. Not invoked by request paths
// or a failed open; the caller must separately establish distinct fresh
// origin/namespace authority. Local empty storage is NOT that proof.
export async function initializeFreshNamespace(storage,offer,clock,{admission=false}={}){
 const pinned=validateServiceOffer(offer);
 const now=clockSecond(clock);
 storage.transactionSync(()=>{
  if(tables(storage).length)throw Error("namespace genesis requires empty storage");
  storage.sql.exec(SCHEMA);
  if(admission)storage.sql.exec(ADMISSION_SCHEMA);
  storage.sql.exec("INSERT INTO namespace_meta(singleton,version,offer_json,catalog_sql,max_live,last_second) VALUES(1,?,?,?,?,?)",VERSION,JSON.stringify(pinned),catalog(storage),pinned.maxLiveCircles,now);
 });
 await storage.sync();
 return {kind:"namespace-genesis",origin:pinned.origin};
}

export class NamespaceAdmission {
 #storage;#offer;#clock;#deliver;#retire;#generate;#admission;#retirement=null;
 #opened=false;#revoked=false;#last=-1;#audit=null;#checked=null;
 #inflight=new WeakSet();
 // deliverReservedCircle(target,ownedEnvelope,offer) with target
 // {circleID,formationID}; retireCommittedCircle(target,offer). The
 // optional CircleID generator exists for deterministic isolated tests.
 // `admission` (optional, CP-CA-001): {verifyToken(raw,now) resolves to
 // {tokenKeyID,nonce,expiresAt}|null, newCirclesPerHour}; the namespace must have been
 // created with the admission tables.
 constructor(storage,offer,clock,deliverReservedCircle,retireCommittedCircle,circleIDGenerator=generateCircleID,{admission=null}={}){
  this.#admission=admission;
  this.#storage=storage;this.#offer=validateServiceOffer(offer);this.#clock=clock;this.#deliver=deliverReservedCircle;this.#retire=retireCommittedCircle;
  if(typeof circleIDGenerator!=="function")throw Error("invalid CircleID generator");
  this.#generate=circleIDGenerator;
 }
 /** A revoked namespace never serves again; its owner opens a fresh one. */
 get revoked(){return this.#revoked;}
 revokeExecution(){this.#revoked=true;this.#inflight=new WeakSet();this.#retirement=null;this.#audit=null;this.#checked=null;}
 #rows(q,...a){return rows(this.#storage,q,...a);}
 #one(q,...a){return one(this.#storage,q,...a);}
 #exec(q,...a){this.#storage.sql.exec(q,...a);}
 #cut(f){
  try{return this.#storage.transactionSync(f);}
  catch{this.revokeExecution();return firstUnavailable();}
 }
 #meta(){
  if(!this.#opened||this.#revoked)throw Error("namespace not qualified");
  const m=this.#one("SELECT * FROM namespace_meta WHERE singleton=1");
  if(m.version!==VERSION||m.offer_json!==JSON.stringify(this.#offer)||m.max_live!==this.#offer.maxLiveCircles)throw Error("namespace offer mismatch");
  int(m.live_count,0,m.max_live);int(m.last_second,0,MAX_UTC_SECOND);
  return m;
 }
 #sample(m=null){
  if(this.#revoked||!this.#opened)return null;
  try{
   const now=clockSecond(this.#clock);
   if(now<this.#last||(m&&now<m.last_second))throw Error("namespace clock regression");
   this.#last=now;return now;
  }catch{this.revokeExecution();return null;}
 }
 openExisting(){
  if(this.#revoked)return firstUnavailable();
  if(this.#opened)return {kind:"namespace-open"};
  return this.#cut(()=>{
   const t=tables(this.#storage);
   // Exactly the core tables, plus the admission tables when (and only
   // when) this execution is configured for CP-CA-001.
   const expected=this.#admission?["admission_provision_hours","admission_spent_tokens","circle_records","namespace_meta"]:["circle_records","namespace_meta"];
   if(JSON.stringify(t)!==JSON.stringify(expected))throw Error("missing/unversioned namespace: never initialize on open");
   const m=this.#one("SELECT * FROM namespace_meta WHERE singleton=1");
   if(m.catalog_sql!==catalog(this.#storage))throw Error("namespace schema drift");
   this.#opened=true;this.#meta();
   if(this.#sample(m)===null)return firstUnavailable();
   return {kind:"namespace-open"};
  });
 }
 // Exact bounded restart audit of current records vs the transaction-
 // maintained live counter. No unbounded count scan, no partial authority.
 // Trusted exclusive writer/current-state model; this does not detect
 // silent whole-domain rollback.
 #auditStep(m){
  const current=tag(m);
  if(this.#checked!==null){
   if(this.#checked!==current)throw Error("unexpected namespace counter mutation");
   return true;
  }
  if(!this.#audit)this.#audit={tag:current,cursor:"",live:0};
  const a=this.#audit;
  if(a.tag!==current)throw Error("namespace changed during audit");
  const r=this.#rows("SELECT formation_id AS formationID,circle_id AS circleID,phase FROM circle_records WHERE formation_id>? ORDER BY formation_id LIMIT ?",a.cursor,NAMESPACE_AUDIT_BATCH+1);
  for(const entry of r.slice(0,NAMESPACE_AUDIT_BATCH)){
   if(!isID(entry.formationID)||!isID(entry.circleID)||entry.formationID<=a.cursor||!["reserved","committed"].includes(entry.phase))throw Error("invalid namespace record");
   a.cursor=entry.formationID;a.live++;
   if(a.live>m.live_count)throw Error("namespace audit count mismatch");
  }
  if(r.length>NAMESPACE_AUDIT_BATCH)return false;
  if(a.live!==m.live_count)throw Error("namespace audit final mismatch");
  this.#audit=null;this.#checked=current;return true;
 }
 // One bounded audit cut without a lookup; see DeliveryStore.reconcileStep.
 reconcileStep(){
  if(!this.#opened||this.#revoked)return firstUnavailable();
  return this.#cut(()=>{
   const m=this.#meta();
   if(this.#sample(m)===null)return firstUnavailable();
   return {kind:this.#auditStep(m)?"reconciled":"reconciling"};
  });
 }
 #byFormation(formationID){
  const r=this.#rows("SELECT formation_id AS formationID,circle_id AS circleID,phase FROM circle_records WHERE formation_id=?",formationID);
  if(r.length>1)throw Error("ambiguous formation record");
  return r[0]??null;
 }
 #byCircle(circleID){
  const r=this.#rows("SELECT formation_id AS formationID,circle_id AS circleID,phase FROM circle_records WHERE circle_id=?",circleID);
  if(r.length>1)throw Error("ambiguous Circle record");
  return r[0]??null;
 }
 #record(r){
  if(r===null)return null;
  if(!isID(r.formationID)||!isID(r.circleID)||!["reserved","committed"].includes(r.phase))throw Error("invalid namespace record");
  return r;
 }
 #resolve(which,id){
  if(!isID(id)||!this.#opened||this.#revoked)return firstUnavailable();
  return this.#cut(()=>{
   const m=this.#meta();if(this.#sample(m)===null||!this.#auditStep(m))return firstUnavailable();
   const r=this.#record(which==="formation"?this.#byFormation(id):this.#byCircle(id));
   if(r===null)return which==="formation"?{kind:"namespace-formation",formationID:id,phase:"absent"}:{kind:"namespace-circle",circleID:id,phase:"absent"};
   return which==="formation"?{kind:"namespace-formation",formationID:id,circleID:r.circleID,phase:r.phase}:{kind:"namespace-circle",circleID:id,formationID:r.formationID,phase:r.phase};
  });
 }
 // Internal routing facts ONLY; never expose phase, occupancy or the
 // mapping on the wire. Read-only, no Circle object is looked up here.
 // FormationID -> CircleID for PUT/activation/formation-abort routes.
 lookupFormation(formationID){return this.#resolve("formation",formationID);}
 // CircleID existence for every /v1/circles/{circleID} route. A retired or
 // never-assigned CircleID is "absent": generic not-found/401, never revived.
 lookupCircle(circleID){return this.#resolve("circle",circleID);}
 #reserve(prepared,token=null){
  return this.#cut(()=>{
   const m=this.#meta(),now=this.#sample(m);
   if(now===null||!this.#auditStep(m))return firstUnavailable();
   const facts=checkPreparedFirst(prepared,now);if(facts.kind!=="local-provision-facts")return facts;
   // A current record for this FormationID belongs to the existing-Circle
   // path (stored creator key only); never a second reservation.
   if(this.#byFormation(facts.formationID)!==null)return firstUnauthorized();
   // CP-CA-001 §5.1: an unspent token and room in the hourly window, then
   // spent-set insert and window count in this same reservation cut.
   if(token&&this.#rows("SELECT 1 FROM admission_spent_tokens WHERE token_key_id=? AND nonce=?",token.tokenKeyID,token.nonce).length)return admissionRequired();
   if(m.live_count>=m.max_live)return firstUnavailable();
   const hour=Math.floor(now/3600);
   if(token&&(this.#rows("SELECT admitted FROM admission_provision_hours WHERE hour=?",hour)[0]?.admitted??0)>=this.#admission.newCirclesPerHour){
    return Object.freeze({...firstUnavailable(),retryAfter:3600-now%3600});
   }
   // CP-FP-001 §6.1: generate the CircleID inside the reservation cut,
   // distinct from every CircleID in current records.
   let circleID=null;
   for(let i=0;i<CIRCLE_ID_ATTEMPTS&&circleID===null;i++){
    const candidate=this.#generate();
    if(!isID(candidate))throw Error("invalid generated CircleID");
    if(candidate===facts.formationID||this.#byCircle(candidate)!==null)continue;
    circleID=candidate;
   }
   if(circleID===null)throw Error("CircleID generator keeps colliding with current records");
   this.#exec("INSERT INTO circle_records(formation_id,circle_id,phase) VALUES (?,?,'reserved')",facts.formationID,circleID);
   if(token){
    this.#exec("DELETE FROM admission_spent_tokens WHERE expires_at<?",now);
    this.#exec("INSERT INTO admission_spent_tokens(token_key_id,nonce,expires_at) VALUES (?,?,?)",token.tokenKeyID,token.nonce,token.expiresAt);
    this.#exec("DELETE FROM admission_provision_hours WHERE hour<?",hour);
    this.#exec("INSERT INTO admission_provision_hours(hour,admitted) VALUES (?,1) ON CONFLICT(hour) DO UPDATE SET admitted=admitted+1",hour);
   }
   this.#exec("UPDATE namespace_meta SET last_second=? WHERE singleton=1",now);
   const next=this.#meta(),r=this.#record(this.#byFormation(facts.formationID));
   if(next.live_count!==m.live_count+1||r?.phase!=="reserved"||r.circleID!==circleID)throw Error("namespace reservation mismatch");
   this.#checked=tag(next);
   return {kind:"reserved",circleID,formationID:facts.formationID};
  });
 }
 #publish(continuation,prepared,reservation,result){
  if(!this.#inflight.has(continuation))return firstUnavailable();
  this.#inflight.delete(continuation);
  return this.#cut(()=>{
   const m=this.#meta(),now=this.#sample(m);
   if(now===null||!this.#auditStep(m))return firstUnavailable();
   const D=prepared.validated.descriptor,r=this.#record(this.#byFormation(D.formationID));
   if(r?.phase!=="reserved"||r.circleID!==reservation.circleID||reservation.formationID!==D.formationID||
      result?.kind!=="committed-first-provision"||
      result.status!==201||result.circleID!==reservation.circleID||result.formationID!==D.formationID||
      result.rosterCommitment!==prepared.validated.rosterCommitment||result.state!=="pending"||
      result.formationOutcome!=="pending"||result.rosterSize!==D.roster.length||result.confirmationsReceived!==0||
      result.expiresAt!==D.expiresAt)throw Error("unqualified/mismatched private first commit acknowledgment");
   this.#exec("UPDATE circle_records SET phase='committed' WHERE formation_id=? AND circle_id=? AND phase='reserved'",D.formationID,reservation.circleID);
   this.#exec("UPDATE namespace_meta SET last_second=? WHERE singleton=1",now);
   const next=this.#meta();
   if(this.#record(this.#byFormation(D.formationID))?.phase!=="committed"||tag(next)!==tag(m))throw Error("namespace publication mismatch");
   this.#checked=tag(next);
   // Exact public projection with the provider-assigned CircleID; not an
   // internal authority token.
   return {kind:"provisioned",status:201,circleID:reservation.circleID,formationID:D.formationID,rosterCommitment:result.rosterCommitment,
    state:"pending",formationOutcome:"pending",rosterSize:D.roster.length,confirmationsReceived:0,expiresAt:D.expiresAt};
  });
 }
 // Private scheduled/administrative maintenance only. Neither request
 // absence nor an elapsed timeout is a cleanup proof. The private callback
 // is bound by the deployment to the same committed Circle object. After a
 // sealed retirement the current record is DELETED and the live slot is
 // released; the CircleID is then absent and never reissued or revived.
 async retire(circleID){
  if(!isID(circleID)||!this.#opened||this.#revoked||typeof this.#retire!=="function")return firstUnavailable();
  if(this.#retirement!==null)return {kind:"retirement-deferred",reason:"maintenance-busy"};
  const start=this.lookupCircle(circleID);
  if(start.kind!=="namespace-circle")return firstUnavailable();
  if(start.phase==="absent")return {kind:"retired",circleID};
  if(start.phase==="reserved")return {kind:"retirement-deferred",reason:"uncertain-reservation"};
  if(start.phase!=="committed")return firstUnavailable();
  const target=Object.freeze({circleID,formationID:start.formationID});
  const continuation=Object.freeze({});this.#retirement=continuation;
  try{
   const result=await this.#retire(target,this.#offer);
   if(this.#revoked||this.#retirement!==continuation||this.#sample()===null)return firstUnavailable();
   if(result?.kind==="retirement-deferred")return result;
   if(result?.kind!=="retirement-sealed"||result.circleID!==circleID||result.origin!==this.#offer.origin)
    throw Error("missing or mismatched private retirement seal");
   const released=this.#cut(()=>{
    const m=this.#meta(),now=this.#sample(m);
    if(now===null||this.#retirement!==continuation||!this.#auditStep(m))return firstUnavailable();
    const r=this.#record(this.#byCircle(circleID));
    if(r?.phase!=="committed"||r.formationID!==target.formationID)throw Error("retirement record mismatch");
    this.#exec("DELETE FROM circle_records WHERE circle_id=? AND formation_id=? AND phase='committed'",circleID,target.formationID);
    this.#exec("UPDATE namespace_meta SET last_second=? WHERE singleton=1",now);
    const after=this.#meta();
    if(this.#byCircle(circleID)!==null||this.#byFormation(target.formationID)!==null||after.live_count!==m.live_count-1)throw Error("retirement counter mismatch");
    this.#checked=tag(after);
    return {kind:"retired",circleID};
   });
   if(released.kind!=="retired")return firstUnavailable();
   await this.#storage.sync();
   if(this.#revoked||this.#retirement!==continuation||this.#sample()===null)return firstUnavailable();
   return released;
  }catch{this.revokeExecution();return firstUnavailable();}
  finally{if(this.#retirement===continuation)this.#retirement=null;}
 }
 async provision(raw){
  if(!this.#opened||this.#revoked||typeof this.#deliver!=="function")return firstUnavailable();
  let prepared,uncertain=false;
  try{
   prepared=await prepareFirstProvision(raw,this.#offer,scope=>{
    const f=this.lookupFormation(scope.formationID);
    if(f.kind!=="namespace-formation"){uncertain=true;return false;}
    return f.phase==="absent";
   },()=>this.#sample());
  }catch{this.revokeExecution();return firstUnavailable();}
  if(uncertain||this.#revoked)return firstUnavailable();
  if(prepared.kind!=="prepared-first-proof")return prepared;
  // CP-CA-001 §5.1: after the creator proof and the descriptor, before the
  // reservation. Every token failure is the one code admission_required.
  let token=null;
  if(this.#admission){
   const now=this.#sample();if(now===null)return firstUnavailable();
   try{token=await this.#admission.verifyToken(raw,now);}catch{return firstUnavailable();}
   if(this.#revoked)return firstUnavailable();
   if(!token)return admissionRequired();
  }
  const reservation=this.#reserve(prepared,token);
  if(reservation.kind!=="reserved")return reservation;
  // Only this volatile continuation can publish. Never reconstruct it from
  // a persisted reserved row, restart, timeout or repeated user request.
  const continuation=Object.freeze({});this.#inflight.add(continuation);
  try{
   await this.#storage.sync();
   if(this.#revoked||!this.#inflight.has(continuation)||checkPreparedFirst(prepared,this.#sample()).kind!=="local-provision-facts")return firstUnavailable();
   // Private trusted binding, not a public HTTP route or user bearer ticket.
   // Reserved Circle re-verifies exact signed envelope, time and local
   // emptiness, and commits first proof + initial state in one native cut.
   const target=Object.freeze({circleID:reservation.circleID,formationID:reservation.formationID});
   const result=await this.#deliver(target,prepared.ownedEnvelope,this.#offer);
   if(this.#revoked||this.#sample()===null)return firstUnavailable();
   const publication=this.#publish(continuation,prepared,reservation,result);
   if(publication.kind!=="provisioned")return firstUnavailable();
   await this.#storage.sync();
   if(this.#revoked||this.#sample()===null)return firstUnavailable();
   return publication;
  }catch{
   this.#inflight.delete(continuation);
   // Preserve the uncertain reserved record and its live slot. Known
   // execution loss prevents subsequent authorization; no cleanup,
   // reservation refund or CircleID reassignment.
   this.revokeExecution();return firstUnavailable();
  }finally{this.#inflight.delete(continuation);}
 }
}
