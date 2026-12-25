// The client side of CP-CA-001 for the self-tests: an independent BigInt
// implementation of RFC 9474 Blind/Finalize (RSABSSA-SHA384-PSS-Deterministic)
// and RFC 9578 §6. TEST CODE ONLY, not constant-time.
import assert from "node:assert/strict";
import {createHash,createPublicKey,randomBytes,verify,constants} from "node:crypto";

export const sha=(alg,b)=>createHash(alg).update(b).digest();
const big=b=>BigInt("0x"+(Buffer.from(b).toString("hex")||"0"));
const bytes=(n,len)=>Buffer.from(n.toString(16).padStart(len*2,"0"),"hex");
function modPow(b,e,m){let r=1n;b%=m;while(e>0n){if(e&1n)r=r*b%m;b=b*b%m;e>>=1n;}return r;}
function modInv(a,m){let [o,r]=[a%m,m],[s,t]=[1n,0n];while(r){const q=o/r;[o,r]=[r,o-q*r];[s,t]=[t,s-q*t];}return (s%m+m)%m;}
function mgf1(seed,len){let out=Buffer.alloc(0);for(let c=0;out.length<len;c++)out=Buffer.concat([out,sha("sha384",Buffer.concat([seed,Buffer.from([c>>>24,c>>>16&255,c>>>8&255,c&255])]))]);return out.subarray(0,len);}
// RFC 8017 EMSA-PSS-ENCODE with SHA-384, salt 48, emBits = 2047.
function pssEncode(msg){
 const emLen=256,salt=randomBytes(48),mHash=sha("sha384",msg);
 const H=sha("sha384",Buffer.concat([Buffer.alloc(8),mHash,salt]));
 const DB=Buffer.concat([Buffer.alloc(emLen-48-48-2),Buffer.from([1]),salt]);
 const masked=Buffer.from(DB.map((b,i)=>b^mgf1(H,emLen-49)[i]));
 masked[0]&=0x7f;
 return Buffer.concat([masked,H,Buffer.from([0xbc])]);
}

/** `issuer` is an entry of clientAdmission.issuerKeys, `authority` the one of the origin. */
export function wallet(authority,issuer){
 const spki=Buffer.from(issuer.publicKey,"base64url");
 const pub=createPublicKey({key:spki.subarray(spki.length-270),format:"der",type:"pkcs1"});
 const n=big(Buffer.from(pub.export({format:"jwk"}).n,"base64url")),e=65537n;
 // TokenChallenge, token_input, blind.
 const name=Buffer.from(authority),len=Buffer.from([0,name.length]);
 const challengeDigest=sha("sha256",Buffer.concat([Buffer.from([0,2]),len,name,Buffer.from([0]),len,name]));
 const keyID=Buffer.from(issuer.tokenKeyID,"base64url");
 return {
  blindOne(){
   const input=Buffer.concat([Buffer.from([0,2]),randomBytes(32),challengeDigest,keyID]);
   let r;do{r=big(randomBytes(256))%n;}while(r<2n);
   return {input,r,blinded:bytes(big(pssEncode(input))*modPow(r,e,n)%n,256)};
  },
  finalize({input,r},blindSignature){
   const sig=bytes(big(Buffer.from(blindSignature,"base64url"))*modInv(r,n)%n,256);
   assert.ok(verify("sha384",input,{key:pub,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:48},sig),"finalized token verifies");
   return Buffer.concat([input,sig]).toString("base64url");
  }
 };
}
