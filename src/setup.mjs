// The settings of a deployed Delivery Service. One Durable Object holds them. The
// operator creates them once at the address the service will keep, and nothing
// changes that address afterwards. It also holds the issuer's keys and the SHA-256
// of the access codes (the enrollment tokens of CP-CA-001). No CircleID, MemberID or
// token of a client ever gets here.
import {DurableObject} from "cloudflare:workers";
import {b64url,fromB64url,pssSPKI} from "./client-admission.mjs";

const DAY=86400,KEY_DAYS=365,OVERLAP_DAYS=30;
// Other objects read the settings again within five minutes. A new key is
// advertised only after all of them know it.
export const SETTINGS_SECONDS=300;
const ADVERTISE_AFTER=2*SETTINGS_SECONDS;
const MAX_CODES=100;

const SCHEMA=[
 "CREATE TABLE IF NOT EXISTS setup(singleton INTEGER PRIMARY KEY CHECK(singleton=1),origin TEXT NOT NULL,offer TEXT NOT NULL,admission INTEGER NOT NULL CHECK(admission IN (0,1)),ready INTEGER NOT NULL DEFAULT 0 CHECK(ready IN (0,1))) STRICT",
 "CREATE TABLE IF NOT EXISTS issuer_keys(token_key_id TEXT PRIMARY KEY NOT NULL,public_key TEXT NOT NULL,modulus TEXT NOT NULL,pkcs8 TEXT NOT NULL,spki TEXT NOT NULL,created_at INTEGER NOT NULL,not_after INTEGER NOT NULL) STRICT",
 "CREATE TABLE IF NOT EXISTS access_codes(sha256 BLOB PRIMARY KEY NOT NULL CHECK(length(sha256)=32),created_at INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))) STRICT",
].join(";\n")+";";

const now=()=>Math.floor(Date.now()/1000);
const base64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const sha256=async b=>new Uint8Array(await crypto.subtle.digest("SHA-256",b));
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");

async function newIssuerKey(){
 const pair=await crypto.subtle.generateKey({name:"RSA-PSS",modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-384"},true,["sign","verify"]);
 const [pkcs8,spki,jwk]=await Promise.all([crypto.subtle.exportKey("pkcs8",pair.privateKey),crypto.subtle.exportKey("spki",pair.publicKey),crypto.subtle.exportKey("jwk",pair.publicKey)]);
 const advertised=pssSPKI(new Uint8Array(spki).slice(-270)); // PKCS#1 is the end of the SPKI
 return {tokenKeyID:b64url(await sha256(advertised)),publicKey:b64url(advertised),modulus:jwk.n,pkcs8:base64(pkcs8),spki:base64(spki)};
}

export class SetupObject extends DurableObject{
 #sql;
 constructor(ctx,env){super(ctx,env);this.#sql=ctx.storage.sql;this.#sql.exec(SCHEMA);}
 #rows(q,...a){return this.#sql.exec(q,...a).toArray();}
 #setup(){return this.#rows("SELECT origin,offer,admission,ready FROM setup")[0]??null;}

 /** Pins the address and the limits. The first call wins, also over a later address. */
 pin(origin,offer,admission){
  this.#sql.exec("INSERT INTO setup(singleton,origin,offer,admission) VALUES(1,?,?,?) ON CONFLICT DO NOTHING",origin,JSON.stringify(offer),admission?1:0);
  return this.#setup().origin;
 }
 /** Opens the service, and returns the first access code if it asks for one. */
 async open(){
  const setup=this.#setup();
  if(!setup||setup.ready)throw Error("nothing to open");
  const code=setup.admission?await this.addCode():null;
  this.#sql.exec("UPDATE setup SET ready=1");
  await this.ctx.storage.sync();
  return code;
 }
 /** Settings without a secret, or null before the address is pinned. */
 async read(){
  const setup=this.#setup();
  if(!setup)return null;
  const {origin,offer,ready}=setup;
  return {origin,offer:JSON.parse(offer),ready:ready===1,keys:setup.admission?(await this.#keys()).map(({pkcs8,...key})=>key):null};
 }
 /** The secrets, for the admission object only. */
 async issuer(){
  const enrollment={};
  for(const c of this.#rows("SELECT sha256,revoked FROM access_codes"))enrollment[hex(c.sha256)]={expiresAt:null,revoked:c.revoked===1};
  return {keys:await this.#keys(),enrollment};
 }
 // One key, and a second one while they overlap. CP-CA-001 §2 allows two.
 async #keys(){
  const current=()=>this.#rows("SELECT token_key_id AS tokenKeyID,public_key AS publicKey,modulus,pkcs8,spki,created_at AS createdAt,not_after AS notAfter FROM issuer_keys WHERE not_after>? ORDER BY not_after",now());
  let keys=current();
  if(!keys.length||keys.at(-1).notAfter<now()+OVERLAP_DAYS*DAY){
   const k=await newIssuerKey(),at=now(),again=current();
   if(!again.length||again.at(-1).notAfter<at+OVERLAP_DAYS*DAY){
    this.#sql.exec("DELETE FROM issuer_keys WHERE not_after<=?",at);
    this.#sql.exec("INSERT INTO issuer_keys(token_key_id,public_key,modulus,pkcs8,spki,created_at,not_after) VALUES(?,?,?,?,?,?,?)",k.tokenKeyID,k.publicKey,k.modulus,k.pkcs8,k.spki,at,at+KEY_DAYS*DAY);
   }
   keys=current();
  }
  return keys.map((k,i)=>({...k,advertised:i===0||k.createdAt+ADVERTISE_AFTER<=now()}));
 }

 /** A new access code. Only its hash stays here, so nobody can show it again. */
 async addCode(){
  const secret=crypto.getRandomValues(new Uint8Array(32)),digest=await sha256(secret);
  if(this.#rows("SELECT count(*) AS n FROM access_codes")[0].n>=MAX_CODES)throw Error("too many access codes");
  this.#sql.exec("INSERT INTO access_codes(sha256,created_at) VALUES(?,?)",digest,now());
  await this.ctx.storage.sync();
  return b64url(secret);
 }
 /** Takes the code itself or its ID, the first eight hexadecimal digits of its hash. */
 async revokeCode(value){
  const secret=fromB64url(value,32),id=secret?hex(await sha256(secret)).slice(0,8):value;
  const found=this.#codes().filter(c=>c.id===id);
  if(found.length!==1)return false;
  this.#sql.exec("UPDATE access_codes SET revoked=1 WHERE sha256=?",found[0].sha256);
  await this.ctx.storage.sync();
  return true;
 }
 #codes(){return this.#rows("SELECT sha256,created_at AS createdAt,revoked FROM access_codes ORDER BY rowid").map(c=>({...c,id:hex(c.sha256).slice(0,8)}));}
 codes(){return this.#codes().map(({id,createdAt,revoked})=>({id,createdAt,revoked:revoked===1}));}
}
