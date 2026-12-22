// CP-CA-001 configuration and RSA for the local harness. LOCAL TEST HARNESS
// ONLY. The profile itself is src/client-admission.mjs. The configuration file
// has the format of CirclePost-Server (see its README).
import {createHash,createPrivateKey,createPublicKey,privateDecrypt,verify,constants} from "node:crypto";
import {readFileSync} from "node:fs";
import {dirname,isAbsolute,join} from "node:path";
import {exact,fromB64url} from "../src/client-admission.mjs";

// RFC 9578 §6.5 AlgorithmIdentifier: id-RSASSA-PSS, SHA-384, MGF1-SHA-384, salt 48.
const PSS_ALGORITHM=Buffer.from("303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a203020130","hex");
const positive=n=>Number.isSafeInteger(n)&&n>0;

/** RFC 9578 §6.5 SubjectPublicKeyInfo of a 2048-bit RSA key. */
export function pssSPKI(publicKey){
 const pkcs1=publicKey.export({type:"pkcs1",format:"der"});
 if(pkcs1.length!==270)throw Error("issuer keys must be RSA 2048 with e=65537");
 const content=Buffer.concat([PSS_ALGORITHM,Buffer.from([0x03,0x82,0x01,0x0f,0x00]),pkcs1]);
 return Buffer.concat([Buffer.from([0x30,0x82,content.length>>8,content.length&0xff]),content]);
}

/** Reads the configuration into plain JSON data. It contains private keys. */
export function loadAdmission(file){
 const config=JSON.parse(readFileSync(file,"utf8")),base=dirname(file);
 const fail=m=>{throw Error("admission configuration: "+m);};
 if(JSON.stringify(config.required)!=='["provision"]'){
  fail(JSON.stringify(config.required)==='["provision","activation"]'
   ?"this implementation redeems tokens on provision only (CP-CA-001 §5.2 needs one transaction with the activation)"
   :'required must be ["provision"]');
 }
 if(JSON.stringify(config.attesters)!=='["enrollment-token"]')fail("only the enrollment-token attester is implemented");
 if(!Array.isArray(config.issuerKeys)||config.issuerKeys.length<1||config.issuerKeys.length>2)fail("issuerKeys must hold one or two keys");
 const keys=config.issuerKeys.map(k=>{
  if(!exact(k,["privateKey","notAfter"])||typeof k.privateKey!=="string"||!Number.isSafeInteger(k.notAfter))fail("issuer key needs privateKey and notAfter");
  const privateKey=createPrivateKey(readFileSync(isAbsolute(k.privateKey)?k.privateKey:join(base,k.privateKey)));
  const publicKey=createPublicKey(privateKey),advertised=pssSPKI(publicKey);
  return {tokenKeyID:createHash("sha256").update(advertised).digest("base64url"),publicKey:advertised.toString("base64url"),
   modulus:publicKey.export({format:"jwk"}).n,notAfter:k.notAfter,
   pkcs8:privateKey.export({type:"pkcs8",format:"der"}).toString("base64"),
   spki:publicKey.export({type:"spki",format:"der"}).toString("base64")};
 });
 for(let i=1;i<keys.length;i++)if(keys[i].notAfter<keys[i-1].notAfter)fail("issuerKeys must be ordered by notAfter");
 const i=config.issuance;
 if(!exact(i,["maxTokensPerRequest","tokensPerCredentialPerDay","requestsPerMinute"])||![i.maxTokensPerRequest,i.tokensPerCredentialPerDay,i.requestsPerMinute].every(positive)||i.maxTokensPerRequest>64)fail("invalid issuance bounds");
 if(!positive(config.newCirclesPerHour))fail("newCirclesPerHour must be a positive safe integer");
 const enrollment={};
 for(const t of config.enrollmentTokens??[]){
  const hash=fromB64url(t?.sha256,32);if(!hash)fail("enrollment token entries need a base64url sha256");
  enrollment[Buffer.from(hash).toString("hex")]={expiresAt:Number.isSafeInteger(t.expiresAt)?t.expiresAt:null,revoked:t.revoked===true};
 }
 return {keys,issuance:{...i},newCirclesPerHour:config.newCirclesPerHour,enrollment};
}

/** The RSA operations with Node's OpenSSL. */
export function nodeRSA(keys){
 const map=new Map(keys.map(k=>[k.tokenKeyID,{
  privateKey:createPrivateKey({key:Buffer.from(k.pkcs8,"base64"),format:"der",type:"pkcs8"}),
  publicKey:createPublicKey({key:Buffer.from(k.spki,"base64"),format:"der",type:"spki"})}]));
 return {
  blindSign:async(id,bytes)=>privateDecrypt({key:map.get(id).privateKey,padding:constants.RSA_NO_PADDING},bytes),
  verify:async(id,message,signature)=>verify("sha384",message,{key:map.get(id).publicKey,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:48},signature)
 };
}
