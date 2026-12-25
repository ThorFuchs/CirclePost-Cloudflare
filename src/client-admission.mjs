// CP-CA-001 client admission, shared by the Node harness and the Durable
// Objects: issuance with the enrollment-token attester and the stateless part
// of redemption. Tokens are redeemed on first provision only. Redemption on
// activation would need the spent set and the Circle in one transaction
// (§5.2), which one object per Circle cannot give, so it is never advertised.
//
// The RSA operations are injected as `rsa`, because each runtime has its own:
//   blindSign(tokenKeyID, bytes) -> 256 bytes   raw RSA private operation
//   verify(tokenKeyID, message, signature)      RSASSA-PSS, SHA-384, salt 48
//
// Issuance and redemption keep separate storage (§6): the issuer never sees a
// CircleID or a token nonce, the namespace never sees a credential.
import {strictJSON} from "./strict-json.mjs";
import {boundedBytes} from "./relay-envelope.mjs";
import {framing,repeatsContentType} from "./http-auth.mjs";

export const PROFILE="circlepost-client-admission-v1";
export const ISSUANCE_TARGET="/v1/admission/tokens";
const LABEL="CirclePost/admission/1/issuance";
const TOKEN_BYTES=354,MAX_BODY=16384,MAX_HEADERS=16384;
const encoder=new TextEncoder();

const sha256=async b=>new Uint8Array(await crypto.subtle.digest("SHA-256",b));
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
export function b64url(bytes){
 let s="";for(const b of bytes)s+=String.fromCharCode(b);
 return btoa(s).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
}
export function fromB64url(s,length){
 if(typeof s!=="string"||!/^[A-Za-z0-9_-]*$/.test(s)||s.length!==Math.ceil(length*4/3))return null;
 const bytes=Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
 return bytes.length===length&&b64url(bytes)===s?bytes:null;
}
function concat(...parts){
 const out=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let at=0;
 for(const p of parts){out.set(p,at);at+=p.length;}
 return out;
}
function canonical(v){
 if(Array.isArray(v))return "["+v.map(canonical).join(",")+"]";
 if(v!==null&&typeof v==="object")return "{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canonical(v[k])).join(",")+"}";
 return JSON.stringify(v);
}
const equal=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
/** Big-endian comparison of two values of equal length. */
function below(a,b){for(let i=0;i<a.length;i++)if(a[i]!==b[i])return a[i]<b[i];return false;}
export const exact=(o,names)=>o!==null&&typeof o==="object"&&!Array.isArray(o)&&Object.keys(o).length===names.length&&names.every(n=>Object.hasOwn(o,n));
const denied=(status,code,retryAfter)=>Object.freeze({kind:"denied",status,code:"circlepost."+code,...(retryAfter!==undefined?{retryAfter}:{})});

// RFC 9578 §6.5 AlgorithmIdentifier: id-RSASSA-PSS, SHA-384, MGF1-SHA-384, salt 48.
const PSS_ALGORITHM="303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a203020130";
/** RFC 9578 §6.5 SubjectPublicKeyInfo from the PKCS#1 bytes of a 2048-bit RSA key. */
export function pssSPKI(pkcs1){
 if(pkcs1.length!==270)throw Error("issuer keys must be RSA 2048 with e=65537");
 const algorithm=Uint8Array.from(PSS_ALGORITHM.match(/../g),h=>parseInt(h,16));
 const content=concat(algorithm,new Uint8Array([0x03,0x82,0x01,0x0f,0x00]),pkcs1);
 return concat(new Uint8Array([0x30,0x82,content.length>>8,content.length&0xff]),content);
}

/** The capabilities document of an origin that requires admission. */
export function advertise(capabilities,a){
 return {...capabilities,supportedOptionalFeatures:[...capabilities.supportedOptionalFeatures,"client-admission"],
  clientAdmission:{profile:PROFILE,required:["provision"],attesters:["enrollment-token"],tokenType:2,
   issuerKeys:(a.advertised??a.keys).map(({tokenKeyID,publicKey,notAfter})=>({tokenKeyID,publicKey,notAfter})),
   issuance:{maxTokensPerRequest:a.issuance.maxTokensPerRequest,tokensPerCredentialPerDay:a.issuance.tokensPerCredentialPerDay,
    requestsPerMinute:a.issuance.requestsPerMinute},
   newCirclesPerHour:a.newCirclesPerHour}};
}

const SCHEMA=[
 "CREATE TABLE IF NOT EXISTS admission_request_digests(digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32),expires_at INTEGER NOT NULL) STRICT, WITHOUT ROWID",
 "CREATE TABLE IF NOT EXISTS admission_issuance_minutes(minute INTEGER PRIMARY KEY NOT NULL,requests INTEGER NOT NULL) STRICT",
 "CREATE TABLE IF NOT EXISTS admission_credentials(credential BLOB PRIMARY KEY NOT NULL CHECK(length(credential)=32),day INTEGER NOT NULL,issued INTEGER NOT NULL) STRICT, WITHOUT ROWID",
].join(";\n")+";";

/**
 * CP-CA-001 §4 issuance over its own storage. `issue(raw)` returns
 * {kind:"issued",body} or a denial. The counters and the replay digest are
 * committed before anything is signed, so a fault can cost a client part of
 * its quota but never yields uncounted signatures.
 */
export function createIssuer(admission,storage,authority,clock,rsa){
 storage.sql.exec(SCHEMA);
 const rows=(q,...a)=>storage.sql.exec(q,...a).toArray();
 return async function issue(raw){
  const headers=new Map();let size=0;
  for(const [name,value] of raw.headerOccurrences){
   size+=name.length+value.length;if(size>MAX_HEADERS)return denied(431,"invalid_request");
   const n=name.toLowerCase();headers.set(n,[...(headers.get(n)??[]),value.trim()]);
  }
  const only=(name,value)=>{const v=headers.get(name);return v?.length===1&&v[0]===value;};
  if(!only("host",authority))return denied(400,"invalid_request");
  for(const n of headers.keys()){
   if(["authorization","cookie","range","content-encoding","trailer","circlepost-member-id","signature-input",
       "signature","content-digest","circlepost-message-id"].includes(n)||n.startsWith("if-"))return denied(400,"invalid_request");
  }
  if(repeatsContentType(headers.get("content-type")))return denied(400,"invalid_request");
  const framed=framing(headers,MAX_BODY);
  if(framed.kind!=="framing")return denied(framed.status,framed.code.replace("circlepost.",""));
  if(!only("content-type","application/json"))return denied(415,"unsupported_media_type");
  let body;try{body=await boundedBytes(raw.body,MAX_BODY);}catch{return denied(413,"payload_too_large");}
  if(framed.length!==null&&framed.length!==body.length)return denied(400,"invalid_request");
  let v;try{v=strictJSON(body);}catch{return denied(400,"invalid_request");}
  if(!exact(v,["attester","issuedAt","tokenKeyID","blindedMessages","evidence"])||!equal(encoder.encode(canonical(v)),body)||
     typeof v.attester!=="string"||!Number.isSafeInteger(v.issuedAt)||!fromB64url(v.tokenKeyID,32)||!Array.isArray(v.blindedMessages)||
     v.blindedMessages.length<1||v.blindedMessages.length>admission.issuance.maxTokensPerRequest||
     v.evidence===null||typeof v.evidence!=="object"||Array.isArray(v.evidence))return denied(400,"invalid_request");
  const blinded=v.blindedMessages.map(m=>fromB64url(m,256));
  if(blinded.some(m=>!m))return denied(400,"invalid_request");
  const key=admission.keys.find(k=>k.tokenKeyID===v.tokenKeyID);
  // RFC 9474 §4.3: the blinded message must be an integer below the modulus.
  if(key){const modulus=fromB64url(key.modulus,256);if(!blinded.every(m=>below(m,modulus)))return denied(400,"invalid_request");}
  const digest=await sha256(encoder.encode(LABEL+"\0"+canonical({attester:v.attester,issuedAt:v.issuedAt,tokenKeyID:v.tokenKeyID,blindedMessages:v.blindedMessages})));
  const secret=exact(v.evidence,["token"])?fromB64url(v.evidence.token,32):null;
  const credential=secret&&await sha256(secret);

  const refusal=storage.transactionSync(()=>{
   const sample=clock();
   if(sample?.trustworthy!==true||sample.executionQualified!==true||!Number.isSafeInteger(sample.now))return denied(503,"delivery_service_unavailable");
   const now=sample.now;
   if(v.issuedAt<now-300||v.issuedAt>now+60)return denied(403,"admission_rejected");
   storage.sql.exec("DELETE FROM admission_request_digests WHERE expires_at<?",now);
   if(rows("SELECT 1 FROM admission_request_digests WHERE digest=?",digest).length)return denied(403,"admission_rejected");
   const minute=Math.floor(now/60);
   storage.sql.exec("DELETE FROM admission_issuance_minutes WHERE minute<?",minute);
   const requests=rows("SELECT requests FROM admission_issuance_minutes WHERE minute=?",minute)[0]?.requests??0;
   if(requests>=admission.issuance.requestsPerMinute)return denied(429,"rate_limited",60-now%60);
   storage.sql.exec("INSERT INTO admission_issuance_minutes(minute,requests) VALUES(?,1) ON CONFLICT(minute) DO UPDATE SET requests=requests+1",minute);
   if(v.attester!=="enrollment-token"||!key||now>key.notAfter||!credential)return denied(403,"admission_rejected");
   const entry=admission.enrollment[hex(credential)];
   if(!entry||entry.revoked||(entry.expiresAt!==null&&now>=entry.expiresAt))return denied(403,"admission_rejected");
   const day=Math.floor(now/86400);
   storage.sql.exec("DELETE FROM admission_credentials WHERE day<?",day-30);
   const row=rows("SELECT day,issued FROM admission_credentials WHERE credential=?",credential)[0];
   const issued=(row?.day===day?row.issued:0)+blinded.length;
   if(issued>admission.issuance.tokensPerCredentialPerDay)return denied(429,"rate_limited",86400-now%86400);
   storage.sql.exec("INSERT INTO admission_credentials(credential,day,issued) VALUES(?,?,?) ON CONFLICT(credential) DO UPDATE SET day=excluded.day,issued=excluded.issued",credential,day,issued);
   storage.sql.exec("INSERT INTO admission_request_digests(digest,expires_at) VALUES(?,?)",digest,now+360);
   return null;
  });
  if(refusal)return refusal;
  const signatures=await Promise.all(blinded.map(m=>rsa.blindSign(key.tokenKeyID,m)));
  return {kind:"issued",body:{tokenKeyID:key.tokenKeyID,blindSignatures:signatures.map(b64url)}};
 };
}

/**
 * The stateless part of CP-CA-001 §5.1 redemption: exactly one well-formed
 * token of type 2, an advertised unexpired key, this origin's challenge and
 * a valid authenticator. Resolves to {tokenKeyID, nonce, expiresAt} or null;
 * the spent set is checked in the namespace reservation cut.
 */
export function createTokenVerifier(admission,authority,rsa){
 const name=encoder.encode(authority),length=Uint8Array.of(name.length>>8,name.length&0xff);
 const challenge=sha256(concat(Uint8Array.of(0,2),length,name,Uint8Array.of(0),length,name));
 return async function verifyToken(raw,now){
  const values=raw.headerOccurrences.filter(([n])=>n.toLowerCase()==="circlepost-admission-token");
  if(values.length!==1)return null;
  const token=fromB64url(values[0][1].trim(),TOKEN_BYTES);
  if(!token||token[0]!==0||token[1]!==2)return null;
  const tokenKeyID=token.slice(66,98),key=admission.keys.find(k=>k.tokenKeyID===b64url(tokenKeyID));
  if(!key||now>key.notAfter||!equal(await challenge,token.slice(34,66)))return null;
  return await rsa.verify(key.tokenKeyID,token.slice(0,98),token.slice(98))===true
   ?Object.freeze({tokenKeyID,nonce:token.slice(2,34),expiresAt:key.notAfter+300}):null;
 };
}
