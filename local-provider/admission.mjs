// CP-CA-001 client admission for the local harness. LOCAL TEST HARNESS ONLY.
//
// Issuance (POST /v1/admission/tokens, enrollment-token attester) with Node's
// OpenSSL: the RFC 9474 BlindSign is raw RSA (RSA_NO_PADDING private
// operation, OpenSSL blinding on), token verification is RSASSA-PSS SHA-384
// with salt 48. Issuance state lives in its own SQLite file; the spent set
// and the newCirclesPerHour window live in the namespace store, in the cut
// that reserves the Circle (src/namespace-admission.mjs). Only the
// provision redemption is supported: activation redemption needs the spent
// set inside each Circle object's transaction, which this split cannot give
// (see README). The configuration format is shared with CirclePost-Server.
import {createHash,createPrivateKey,createPublicKey,privateDecrypt,verify,constants} from "node:crypto";
import {readFileSync} from "node:fs";
import {dirname,isAbsolute,join} from "node:path";
import {strictJSON} from "../src/strict-json.mjs";

export const PROFILE="circlepost-client-admission-v1";
const LABEL="CirclePost/admission/1/issuance";
const TOKEN_BYTES=354;
const ATTESTERS=["apple-app-attest","android-key-attestation","enrollment-token"];
// RFC 9578 §6.5 AlgorithmIdentifier: id-RSASSA-PSS, SHA-384, MGF1-SHA-384, salt 48.
const PSS_ALGORITHM=Buffer.from("303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a203020130","hex");

const sha256=b=>createHash("sha256").update(b).digest();
const b64url=b=>Buffer.from(b).toString("base64url");
function fromB64url(s,length){
 if(typeof s!=="string"||!/^[A-Za-z0-9_-]*$/.test(s))return null;
 const b=Buffer.from(s,"base64url");
 return b.length===length&&b.toString("base64url")===s?b:null;
}
function canonical(v){
 if(Array.isArray(v))return "["+v.map(canonical).join(",")+"]";
 if(v!==null&&typeof v==="object")return "{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canonical(v[k])).join(",")+"}";
 return JSON.stringify(v);
}
const exact=(o,names)=>o!==null&&typeof o==="object"&&!Array.isArray(o)&&Object.keys(o).length===names.length&&names.every(n=>Object.hasOwn(o,n));
const positive=n=>Number.isSafeInteger(n)&&n>0;
const denied=(status,code,retryAfter)=>Object.freeze({kind:"denied",status,code:"circlepost."+code,...(retryAfter!==undefined?{retryAfter}:{})});

/** RFC 9578 §6.5 SubjectPublicKeyInfo of a 2048-bit RSA key. */
export function pssSPKI(publicKey){
 const pkcs1=publicKey.export({type:"pkcs1",format:"der"});
 if(pkcs1.length!==270)throw Error("issuer keys must be RSA 2048 with e=65537");
 const content=Buffer.concat([PSS_ALGORITHM,Buffer.from([0x03,0x82,0x01,0x0f,0x00]),pkcs1]);
 return Buffer.concat([Buffer.from([0x30,0x82,content.length>>8,content.length&0xff]),content]);
}
export function challengeDigest(authority){
 const name=Buffer.from(authority,"utf8"),len=Buffer.from([name.length>>8,name.length&0xff]);
 return sha256(Buffer.concat([Buffer.from([0,2]),len,name,Buffer.from([0]),len,name]));
}

/** Reads the shared JSON configuration (see CirclePost-Server README). */
export function loadAdmission(file){
 const config=JSON.parse(readFileSync(file,"utf8")),base=dirname(file);
 const fail=m=>{throw Error("admission configuration: "+m);};
 const required=config.required;
 if(JSON.stringify(required)!=='["provision"]'){
  fail(JSON.stringify(required)==='["provision","activation"]'
   ?"the Node harness redeems tokens on provision only (activation redemption needs a per-Circle spent set)"
   :'required must be ["provision"]');
 }
 if(JSON.stringify(config.attesters)!=='["enrollment-token"]')fail("the Node harness implements only the enrollment-token attester");
 if(!Array.isArray(config.issuerKeys)||config.issuerKeys.length<1||config.issuerKeys.length>2)fail("issuerKeys must hold one or two keys");
 const keys=config.issuerKeys.map(k=>{
  if(!exact(k,["privateKey","notAfter"])||typeof k.privateKey!=="string"||!Number.isSafeInteger(k.notAfter))fail("issuer key needs privateKey and notAfter");
  const privateKey=createPrivateKey(readFileSync(isAbsolute(k.privateKey)?k.privateKey:join(base,k.privateKey)));
  const publicKey=createPublicKey(privateKey);
  const spki=pssSPKI(publicKey);
  return Object.freeze({privateKey,publicKey,spki,tokenKeyID:sha256(spki),notAfter:k.notAfter});
 });
 for(let i=1;i<keys.length;i++)if(keys[i].notAfter<keys[i-1].notAfter)fail("issuerKeys must be ordered by notAfter");
 const i=config.issuance;
 if(!exact(i,["maxTokensPerRequest","tokensPerCredentialPerDay","requestsPerMinute"])||![i.maxTokensPerRequest,i.tokensPerCredentialPerDay,i.requestsPerMinute].every(positive)||i.maxTokensPerRequest>64)fail("invalid issuance bounds");
 if(!positive(config.newCirclesPerHour))fail("newCirclesPerHour must be a positive safe integer");
 const enrollment=new Map();
 for(const t of config.enrollmentTokens??[]){
  const hash=fromB64url(t?.sha256,32);if(!hash)fail("enrollment token entries need a base64url sha256");
  enrollment.set(hash.toString("hex"),{expiresAt:Number.isSafeInteger(t.expiresAt)?t.expiresAt:null,revoked:t.revoked===true});
 }
 return Object.freeze({required:["provision"],attesters:["enrollment-token"],keys,issuance:Object.freeze({...i}),
  newCirclesPerHour:config.newCirclesPerHour,enrollment});
}

/** The clientAdmission discovery object. */
export function discovery(a){
 return {profile:PROFILE,required:a.required,attesters:a.attesters,tokenType:2,
  issuerKeys:a.keys.map(k=>({tokenKeyID:b64url(k.tokenKeyID),publicKey:b64url(k.spki),notAfter:k.notAfter})),
  issuance:{maxTokensPerRequest:a.issuance.maxTokensPerRequest,tokensPerCredentialPerDay:a.issuance.tokensPerCredentialPerDay,
   requestsPerMinute:a.issuance.requestsPerMinute},
  newCirclesPerHour:a.newCirclesPerHour};
}

const ISSUANCE_SCHEMA=[
 "CREATE TABLE IF NOT EXISTS admission_request_digests(digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32),expires_at INTEGER NOT NULL) STRICT, WITHOUT ROWID",
 "CREATE TABLE IF NOT EXISTS admission_issuance_minutes(minute INTEGER PRIMARY KEY NOT NULL,requests INTEGER NOT NULL) STRICT",
 "CREATE TABLE IF NOT EXISTS admission_credentials(credential BLOB PRIMARY KEY NOT NULL CHECK(length(credential)=32),day INTEGER NOT NULL,issued INTEGER NOT NULL) STRICT, WITHOUT ROWID",
].join(";\n")+";";

/**
 * CP-CA-001 §4 issuance over its own storage (credential state, replay
 * digests, the per-minute bound). Returns {status, body} or a denial.
 */
export function createIssuer(admission,storage,authority){
 storage.sql.exec(ISSUANCE_SCHEMA);
 const rows=(q,...a)=>storage.sql.exec(q,...a).toArray();
 return function issue(raw,body,now){
  const headers=new Map();
  for(const [name,value] of raw.headerOccurrences){
   const n=name.toLowerCase();headers.set(n,[...(headers.get(n)??[]),value.trim()]);
  }
  if(JSON.stringify(headers.get("host"))!==JSON.stringify([authority]))return denied(400,"invalid_request");
  for(const n of headers.keys()){
   if(["authorization","cookie","range","content-encoding","trailer","transfer-encoding","circlepost-member-id","signature-input",
       "signature","content-digest","circlepost-admission-token"].includes(n)||n.startsWith("if-"))return denied(400,"invalid_request");
  }
  if(JSON.stringify(headers.get("content-type"))!=='["application/json"]')return denied(415,"unsupported_media_type");
  if(!body?.length)return denied(400,"invalid_request");
  if(body.length>16384)return denied(413,"payload_too_large");
  let v;try{v=strictJSON(body);}catch{return denied(400,"invalid_request");}
  if(!exact(v,["attester","issuedAt","tokenKeyID","blindedMessages","evidence"])||Buffer.compare(Buffer.from(canonical(v)),Buffer.from(body))!==0||
     typeof v.attester!=="string"||!Number.isSafeInteger(v.issuedAt)||!fromB64url(v.tokenKeyID,32)||!Array.isArray(v.blindedMessages)||
     v.blindedMessages.length<1||v.blindedMessages.length>admission.issuance.maxTokensPerRequest||
     v.evidence===null||typeof v.evidence!=="object"||Array.isArray(v.evidence))return denied(400,"invalid_request");
  const blinded=v.blindedMessages.map(m=>fromB64url(m,256));
  if(blinded.some(m=>!m))return denied(400,"invalid_request");
  if(v.issuedAt<now-300||v.issuedAt>now+60)return denied(403,"admission_rejected");
  const digest=sha256(Buffer.concat([Buffer.from(LABEL+"\0"),
   Buffer.from(canonical({attester:v.attester,issuedAt:v.issuedAt,tokenKeyID:v.tokenKeyID,blindedMessages:v.blindedMessages}))]));
  return storage.transactionSync(()=>{
   storage.sql.exec("DELETE FROM admission_request_digests WHERE expires_at<?",now);
   if(rows("SELECT 1 FROM admission_request_digests WHERE digest=?",digest).length)return denied(403,"admission_rejected");
   const minute=Math.floor(now/60);
   storage.sql.exec("DELETE FROM admission_issuance_minutes WHERE minute<?",minute);
   const requests=rows("SELECT requests FROM admission_issuance_minutes WHERE minute=?",minute)[0]?.requests??0;
   if(requests>=admission.issuance.requestsPerMinute)return denied(429,"rate_limited",60-now%60);
   storage.sql.exec("INSERT INTO admission_issuance_minutes(minute,requests) VALUES(?,1) ON CONFLICT(minute) DO UPDATE SET requests=requests+1",minute);
   const key=admission.keys.find(k=>b64url(k.tokenKeyID)===v.tokenKeyID);
   if(!ATTESTERS.includes(v.attester)||!admission.attesters.includes(v.attester)||!key||now>key.notAfter)return denied(403,"admission_rejected");
   if(!exact(v.evidence,["token"]))return denied(403,"admission_rejected");
   const secret=fromB64url(v.evidence.token,32);if(!secret)return denied(403,"admission_rejected");
   const credential=sha256(secret),entry=admission.enrollment.get(credential.toString("hex"));
   if(!entry||entry.revoked||(entry.expiresAt!==null&&now>=entry.expiresAt))return denied(403,"admission_rejected");
   const day=Math.floor(now/86400);
   storage.sql.exec("DELETE FROM admission_credentials WHERE day<?",day-30);
   const row=rows("SELECT day,issued FROM admission_credentials WHERE credential=?",credential)[0];
   const today=row&&row.day===day?row.issued:0;
   if(today+blinded.length>admission.issuance.tokensPerCredentialPerDay)return denied(429,"rate_limited",86400-now%86400);
   let signatures;
   try{signatures=blinded.map(m=>privateDecrypt({key:key.privateKey,padding:constants.RSA_NO_PADDING},m));}
   catch{return denied(400,"invalid_request");}
   storage.sql.exec("INSERT INTO admission_credentials(credential,day,issued) VALUES(?,?,?) ON CONFLICT(credential) DO UPDATE SET day=excluded.day,issued=excluded.issued",credential,day,today+blinded.length);
   storage.sql.exec("INSERT INTO admission_request_digests(digest,expires_at) VALUES(?,?)",digest,now+360);
   return {kind:"issued",status:200,body:{tokenKeyID:v.tokenKeyID,blindSignatures:signatures.map(b64url)}};
  });
 };
}

/**
 * The stateless part of CP-CA-001 §5.1 redemption: exactly one well-formed
 * token of type 2, an advertised unexpired key, this origin's challenge and
 * a valid authenticator. Returns {tokenKeyID, nonce, expiresAt} or null;
 * the spent set is checked in the namespace reservation cut.
 */
export function createTokenVerifier(admission,authority){
 const digest=challengeDigest(authority);
 return function verifyToken(raw,now){
  const values=raw.headerOccurrences.filter(([n])=>n.toLowerCase()==="circlepost-admission-token");
  if(values.length!==1)return null;
  const token=fromB64url(values[0][1].trim(),TOKEN_BYTES);
  if(!token||token[0]!==0||token[1]!==2)return null;
  const key=admission.keys.find(k=>k.tokenKeyID.equals(token.subarray(66,98)));
  if(!key||now>key.notAfter||!digest.equals(token.subarray(34,66)))return null;
  const ok=verify("sha384",token.subarray(0,98),{key:key.publicKey,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:48},token.subarray(98));
  return ok?Object.freeze({tokenKeyID:Buffer.from(key.tokenKeyID),nonce:Buffer.from(token.subarray(2,34)),expiresAt:key.notAfter+300}):null;
 };
}
