// I01-C01: exact candidate SQLite schema and production-candidate offer
// module, local Node SQLite only. No fake HTTP proof, no deployment.
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync,mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {validateServiceOffer,derivedOfferBounds,offerBindings,OFFER_COLUMNS,OFFER_FIELDS,SELECT_CIRCLE_OFFER,requirePinnedOffer,retentionDeadline,MAX_UTC_SECOND} from "../src/service-offer.ts";
const schemaURL=new URL("../schema-store.sql",import.meta.url);
const schema=readFileSync(schemaURL,"utf8");
const root=new URL("../",import.meta.url);
// Current fixtures: no client CircleID, live-only namespace capacity.
const fixtures=new URL("vendor/circlepost-spec/",root);
const read=n=>JSON.parse(readFileSync(new URL(n+".json",fixtures),"utf8"));
const formation=read("circle-provision-provider-regression");
// Synthetic Provider-assigned CircleID; the descriptor never carries one.
const CIRCLE_ID="AAECAwQFBgcICQoLDA0ODw";
assert(!Object.hasOwn(formation,"circleID"));assert.notEqual(CIRCLE_ID,formation.formationID);
const M=formation.roster[0].memberID,K=formation.roster[0].authorizationKey.keyID;
const T=formation.issuedAt+300;
const MAX=Number.MAX_SAFE_INTEGER;
function fromFixture(f) {
 const l=f.limits;
 return validateServiceOffer({origin:formation.deliveryOrigin,retentionSeconds:l.minimumRetentionSeconds,maxRetainedMessages:l.maxRetainedMessages,maxRetainedPayloadBytes:l.maxRetainedPayloadBytes,dataRequestsPerMemberPerMinute:l.dataRequestsPerMemberPerMinute,controlRequestsPerMemberPerMinute:l.controlRequestsPerMemberPerMinute,newAppendsPerMemberPerDay:l.newAppendsPerMemberPerDay,...f.namespaceCapacity});
}
const legacy=fromFixture(read("capabilities-core")),alternate=fromFixture(read("capabilities-core-configured-example"));
assert.deepEqual(derivedOfferBounds(legacy),{liveNonces:3456,newAppendsPerCirclePerDay:960});
assert.deepEqual(derivedOfferBounds(alternate),{liveNonces:5280,newAppendsPerCirclePerDay:3200});
const boundary=validateServiceOffer({...legacy,dataRequestsPerMemberPerMinute:187649984473769,controlRequestsPerMemberPerMinute:1,newAppendsPerMemberPerDay:1125899906842623,maxRetainedMessages:MAX,maxRetainedPayloadBytes:MAX,maxLiveCircles:MAX});
assert.deepEqual(derivedOfferBounds(boundary),{liveNonces:9007199254740960,newAppendsPerCirclePerDay:9007199254740984});
const invalid=[
 {origin:"http://provider.invalid"},{origin:"https://provider.invalid/"},{origin:"https://PROVIDER.invalid"},{origin:"https://user@provider.invalid"},
 {retentionSeconds:86460},{retentionSeconds:7776001},{retentionSeconds:86461.5},{retentionSeconds:"86461"},
 {maxRetainedMessages:0},{maxRetainedMessages:MAX+1},{maxRetainedPayloadBytes:65535},{maxRetainedPayloadBytes:Infinity},
 {dataRequestsPerMemberPerMinute:0},{controlRequestsPerMemberPerMinute:0},{newAppendsPerMemberPerDay:0},
 {dataRequestsPerMemberPerMinute:187649984473769,controlRequestsPerMemberPerMinute:2},
 {newAppendsPerMemberPerDay:1125899906842624},{maxLiveCircles:0},{maxLiveCircles:MAX+1},{maxLiveCircles:1.5},{maxLifetimeCircleIDs:10000},
 {unknown:1}
];
for(const patch of invalid)assert.throws(()=>validateServiceOffer({...legacy,...patch}));
for(const field of OFFER_FIELDS){const missing={...legacy};delete missing[field];assert.throws(()=>validateServiceOffer(missing));}
assert(Object.isFrozen(validateServiceOffer(legacy)));
const q=(db,sql,...args)=>db.prepare(sql).all(...args);
const run=(db,sql,...args)=>db.prepare(sql).run(...args);
const tx=(db,f)=>{db.exec("BEGIN IMMEDIATE");try{const result=f();db.exec("COMMIT");return result;}catch(e){db.exec("ROLLBACK");throw e;}};
const connect=path=>{const db=new DatabaseSync(path);db.exec("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");return db;};
const columns=["singleton","circle_state","circle_id","formation_id","formation_profile","creator_member_id","formation_issued_at","formation_expires_at","formation_outcome","formation_context_commitment","formation_descriptor_jcs","roster_commitment","created_at",...OFFER_COLUMNS];
const values=o=>[1,"pending",CIRCLE_ID,formation.formationID,formation.formationProfile,formation.creatorMemberID,formation.issuedAt,formation.expiresAt,"pending",formation.formationContextCommitment,new Uint8Array([1]),formation.rosterCommitment,String(T),...offerBindings(o)];
const insert=(db,o,replace=false)=>run(db,"INSERT "+(replace?"OR REPLACE ":"")+"INTO circle_meta("+columns.join(",")+") VALUES("+columns.map(()=>"?").join(",")+")",...values(o));
const select=(db,o)=>requirePinnedOffer(o,q(db,SELECT_CIRCLE_OFFER));
const facts=db=>q(db,"SELECT head_sequence,retention_floor,retained_message_count,retained_payload_bytes,last_retention_second FROM circle_meta").map(r=>Object.values(r));
const windows=db=>q(db,"SELECT minute_bucket,data_count,control_count,day_bucket,new_appends FROM member_resource_windows").map(r=>Object.values(r));
function seed(db,o){
 insert(db,o);
 run(db,"INSERT INTO members VALUES (?,?,'active')",M,K);
 run(db,"INSERT INTO member_authorization_keys(member_id,key_id,algorithm,public_key,key_state,registered_at) VALUES (?,?,'ed25519',?,'active',?)",M,K,new Uint8Array(32).fill(7),String(T));
 run(db,"INSERT INTO member_resource_windows VALUES (?,?,0,0,?,0)",M,Math.floor(T/60),Math.floor(T/86400));
 run(db,"UPDATE circle_meta SET circle_state='active',formation_outcome='activated',last_retention_second=?",T);
}
function append(db,seq,body,stored=T){
 run(db,"INSERT INTO messages VALUES (?,?,?,?,?,?)",seq,M,"synthetic-"+seq,body,"synthetic-digest",stored);
 run(db,"UPDATE circle_meta SET head_sequence=?",seq);
}
// Check the SQLite constraint error category, not an arbitrary trigger message.
const reject=f=>assert.throws(f,e=>e?.code==="ERR_SQLITE_ERROR"&&e?.errstr==="constraint failed");
const dir=mkdtempSync(join(tmpdir(),"circlepost-c01-"));let db;
let offerCount=0, mismatchCount=0, largeRows=0;
try{
 // Small configured bounds and two admitted example configurations. No
 // production capacity promise: these are local, synthetic SQLite fixtures.
 const offers=[86461,172800,604800,2592000,7776000].map((r,i)=>validateServiceOffer({...legacy,retentionSeconds:r,maxRetainedMessages:2+i,maxRetainedPayloadBytes:65536,dataRequestsPerMemberPerMinute:3+i,controlRequestsPerMemberPerMinute:2+i,newAppendsPerMemberPerDay:4+i}));
 offers.push(legacy,alternate,boundary);
 for(const [i,o] of offers.entries()){
  const path=join(dir,"offer-"+i+".sqlite");db=connect(path);db.exec(schema);
  // Fresh schema only: applying it again or to an old store is forbidden.
  assert.throws(()=>db.exec(schema));
  assert.throws(()=>select(db,o));
  const before=q(db,"SELECT COUNT(*) AS n FROM circle_meta")[0].n;assert.equal(before,0);
  assert.throws(()=>tx(db,()=>{seed(db,o);throw Error("injected first-state rollback");}),/injected/);
  assert.equal(q(db,"SELECT COUNT(*) AS n FROM circle_meta")[0].n,0);
  assert.equal(q(db,"SELECT COUNT(*) AS n FROM sqlite_master WHERE name LIKE '%tombstone%'")[0].n,0);
  tx(db,()=>seed(db,o));assert.deepEqual(select(db,o),o);
  for(const [j,key] of OFFER_FIELDS.entries()){
   const col=OFFER_COLUMNS[j],value=key==="origin"?"https://different.invalid":(o[key]===MAX?o[key]-1:o[key]+1);
   reject(()=>run(db,"UPDATE circle_meta SET "+col+"=?",value));
   assert.throws(()=>select(db,{...o,[key]:value}));
   mismatchCount++;
  }
  reject(()=>insert(db,o,true));assert.deepEqual(select(db,o),o);
  const old=windows(db);const [d,c,a]=[o.dataRequestsPerMemberPerMinute,o.controlRequestsPerMemberPerMinute,o.newAppendsPerMemberPerDay];
  for(const [col,cap] of [["data_count",d],["control_count",c],["new_appends",a]]){
   reject(()=>run(db,"UPDATE member_resource_windows SET "+col+"=?",cap+1));
   assert.deepEqual(windows(db),old);
  }
  run(db,"UPDATE member_resource_windows SET data_count=?,control_count=?,new_appends=?",d,c,a);
  assert.deepEqual(windows(db)[0].filter((_,j)=>[1,2,4].includes(j)),[d,c,a]);
  reject(()=>run(db,"UPDATE member_resource_windows SET data_count=0"));
  // Deliberate rollback preserves counters/head and exact offer.
  const pristine=facts(db);
  assert.throws(()=>tx(db,()=>{append(db,"1",new Uint8Array([1]));throw Error("injected append rollback");}),/injected/);
  assert.deepEqual(facts(db),pristine);
  assert.equal(q(db,"SELECT COUNT(*) AS n FROM messages")[0].n,0);
  if(i<5){
   tx(db,()=>append(db,"1",new Uint8Array(65536)));
   const full=facts(db);
   reject(()=>tx(db,()=>append(db,"2",new Uint8Array([2]))));assert.deepEqual(facts(db),full);
   // Test row cap independently after a synthetic eligible prefix expiry.
   // C02 will own qualified time and actual bounded expiry, not this seed.
   tx(db,()=>{
    const now=T+o.retentionSeconds;
    run(db,"DELETE FROM messages WHERE stored_at<=?",now-o.retentionSeconds);
    run(db,"UPDATE circle_meta SET retention_floor='2',last_retention_second=?",now);
    for(let n=0;n<o.maxRetainedMessages;n++)append(db,String(n+2),new Uint8Array([n]),now);
   });
   const rowFull=facts(db);
   reject(()=>tx(db,()=>append(db,"99",new Uint8Array([1]),T+o.retentionSeconds)));assert.deepEqual(facts(db),rowFull);
   assert.equal(rowFull[0][2],o.maxRetainedMessages);
  }
  if(o===alternate){
   // Actually persist beyond a fixed 16 MiB ceiling.
   tx(db,()=>{for(let n=1;n<=272;n++)append(db,String(n),new Uint8Array(65536));});
   largeRows=q(db,"SELECT count(*) AS n FROM messages")[0].n;assert.equal(largeRows,272);
   assert.equal(facts(db)[0][3],17*1024*1024);
  }
  const persisted=facts(db);db.close();db=connect(path);
  assert.deepEqual(select(db,o),o);assert.deepEqual(facts(db),persisted);
  if(o===alternate)assert.equal(q(db,"SELECT sum(length(payload)) AS n FROM messages")[0].n,17*1024*1024);
  assert.equal(q(db,"PRAGMA integrity_check")[0].integrity_check,"ok");
  assert.equal(q(db,"PRAGMA foreign_key_check").length,0);
  db.close();db=undefined;offerCount++;
 }
 // Exercise SQL constraint backstops independently of TS offer validation.
 db=connect(":memory:");db.exec(schema);
 const rawInsert=vals=>run(db,"INSERT INTO circle_meta("+columns.join(",")+") VALUES("+columns.map(()=>"?").join(",")+")",...vals);
 const rawInvalid=[
  ["retentionSeconds",86460],["retentionSeconds",7776001],
  ["maxRetainedMessages",0],["maxRetainedPayloadBytes",65535],
  ["dataRequestsPerMemberPerMinute",0],["controlRequestsPerMemberPerMinute",0],
  ["newAppendsPerMemberPerDay",1125899906842624],
  ["maxLiveCircles",0],["maxLiveCircles",MAX+1],
  ["dataRequestsPerMemberPerMinute",187649984473770],
 ];
 for(const [field,value] of rawInvalid){
  const vals=values(legacy);vals[columns.length-OFFER_FIELDS.length+OFFER_FIELDS.indexOf(field)]=value;
  reject(()=>rawInsert(vals));assert.equal(q(db,"SELECT COUNT(*) AS n FROM circle_meta")[0].n,0);
 }
 // The Provider-assigned CircleID never equals the client FormationID.
 {const vals=values(legacy);vals[2]=formation.formationID;reject(()=>rawInsert(vals));}
 // One Circle per store: no second row, also not under a fresh CircleID.
 rawInsert(values(legacy));
 {const vals=values(legacy);vals[2]="AQIDBAUGBwgJCgsMDQ4PEA";reject(()=>rawInsert(vals));}
 run(db,"DELETE FROM circle_meta");
 const noOffer=columns.slice(0,-OFFER_COLUMNS.length);
 reject(()=>run(db,"INSERT INTO circle_meta("+noOffer.join(",")+") VALUES("+noOffer.map(()=>"?").join(",")+")",...values(legacy).slice(0,-OFFER_COLUMNS.length)));
 db.close();db=undefined;
 // Timestamp and exact decimal sequence boundaries, on fresh isolated stores.
 // Deliberately sparse synthetic high sequence rows test representation only,
 // not full contiguous log semantics (C02).
 for(const o of [offers[0],legacy]){
  db=connect(":memory:");db.exec(schema);tx(db,()=>seed(db,o));
  const last=MAX_UTC_SECOND-o.retentionSeconds;
  assert.equal(retentionDeadline(last,o),MAX_UTC_SECOND);
  assert.throws(()=>retentionDeadline(last+1,o));
  const high="9007199254740993",end="18446744073709551614";
  reject(()=>tx(db,()=>append(db,high,new Uint8Array([1]),last+1)));
  tx(db,()=>append(db,high,new Uint8Array([1]),last));
  reject(()=>tx(db,()=>append(db,"18446744073709551615",new Uint8Array([1]),last)));
  tx(db,()=>append(db,end,new Uint8Array([2]),last));
  assert.deepEqual(q(db,"SELECT sequence FROM messages ORDER BY length(sequence),sequence").map(r=>r.sequence),[high,end]);
  reject(()=>run(db,"UPDATE circle_meta SET circle_state='closed',closed_at=?,final_head=head_sequence",last+1));
  run(db,"UPDATE circle_meta SET circle_state='closed',closed_at=?,final_head=head_sequence",last);
  assert.deepEqual(select(db,o),o);
  db.close();db=undefined;
 }
 // The design-schema table layout must not silently pass as the store schema.
 // This is not an upgrade path. SQL structural checks are not arbitrary SQL security.
 db=connect(":memory:");db.exec(readFileSync(new URL("../schema.sql",import.meta.url),"utf8"));
 assert.throws(()=>db.exec(schema));assert.throws(()=>select(db,legacy));db.close();db=undefined;
 console.log(JSON.stringify({kind:"I01_C01_LOCAL_STORAGE_COMPONENT_QUALIFICATION",node:process.version,sqlite:qVersion(),offers:offerCount,invalidOfferPatches:invalid.length,missingFields:OFFER_FIELDS.length,immutableOfferFieldChecks:mismatchCount,retainedLargeRows:largeRows,retainedLargeBytes:largeRows*65536,schemaSHA256:createHash("sha256").update(schema).digest("hex"),actualConformance:"NOT_RUN",cloudflareProduction:"NOT_RUN",qualifiedTime:"NOT_RUN",publicRoutes:"DISABLED"}));
}finally{if(db)db.close();rmSync(dir,{recursive:true,force:true});}
function qVersion(){const d=new DatabaseSync(":memory:");try{return d.prepare("SELECT sqlite_version() AS v").get().v;}finally{d.close();}}
