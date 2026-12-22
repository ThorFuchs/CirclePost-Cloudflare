// CP-CA-001 issuance and redemption self-test over real loopback HTTP, for both
// runtimes: node (default) and CIRCLEPOST_LOCAL_RUNTIME=workerd.
// The client side is an independent BigInt implementation of RFC 9474
// Blind/Finalize (RSABSSA-SHA384-PSS-Deterministic) and RFC 9578 §6, so the
// issuer (OpenSSL or Cloudflare's RSA-RAW) is checked against code it does not
// share. No conformance claim.
import assert from "node:assert/strict";
import {createHash,createPublicKey,generateKeyPairSync,randomBytes,verify,constants} from "node:crypto";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {spawn} from "node:child_process";
import {createInterface} from "node:readline";
import {fileURLToPath} from "node:url";
import {newFormation,newMember,signedHeaders} from "./signed-client.mjs";

const sha=(alg,b)=>createHash(alg).update(b).digest();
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
const b64=b=>Buffer.from(b).toString("base64url");

const dir=mkdtempSync(join(tmpdir(),"circlepost-admission-selftest-"));
const origin="https://delivery.example:8443";
const secret=randomBytes(32);
const {privateKey}=generateKeyPairSync("rsa",{modulusLength:2048,publicExponent:65537});
writeFileSync(join(dir,"issuer.pem"),privateKey.export({type:"pkcs8",format:"pem"}));
writeFileSync(join(dir,"admission.json"),JSON.stringify({required:["provision"],attesters:["enrollment-token"],
 issuerKeys:[{privateKey:"issuer.pem",notAfter:4102444800}],
 issuance:{maxTokensPerRequest:4,tokensPerCredentialPerDay:6,requestsPerMinute:600},newCirclesPerHour:2,
 enrollmentTokens:[{sha256:b64(sha("sha256",secret))}]}));
const runtime=process.env.CIRCLEPOST_LOCAL_RUNTIME??"node";
const server=spawn(process.execPath,["--no-warnings",fileURLToPath(new URL("./server.mjs",import.meta.url)),"--origin",origin,
 "--dir",join(dir,"store"),"--port","0","--control-port","0","--admission",join(dir,"admission.json")],{stdio:["ignore","pipe","inherit"]});
const started=await new Promise((done,fail)=>{
 server.once("exit",status=>fail(Error("server stopped with status "+status)));
 createInterface({input:server.stdout}).on("line",line=>{const e=JSON.parse(line);if(e.kind==="circlepost-s04-local-provider")done(e);});
});
assert.equal(started.runtime,runtime);
const base=started.listen;
let checks=0;
async function call(method,target,{headers={},body}={}){
 const r=await fetch(base+target,{method,headers,body});checks++;
 return {status:r.status,headers:r.headers,body:await r.json()};
}
try{
 // Discovery: the capability and the RFC 9578 §6.5 key encoding.
 const d=(await call("GET","/v1/capabilities")).body;
 assert.deepEqual(d.supportedOptionalFeatures,["client-admission"]);
 const ca=d.clientAdmission;
 assert.deepEqual(Object.keys(ca),["profile","required","attesters","tokenType","issuerKeys","issuance","newCirclesPerHour"]);
 assert.equal(ca.profile,"circlepost-client-admission-v1");
 const spki=Buffer.from(ca.issuerKeys[0].publicKey,"base64url");
 assert.equal(spki.length,342);
 assert.equal(ca.issuerKeys[0].tokenKeyID,b64(sha("sha256",spki)));
 assert.equal(spki.subarray(8,19).toString("hex"),"2a864886f70d01010a3030","id-RSASSA-PSS with parameters");
 const pub=createPublicKey({key:spki.subarray(spki.length-270),format:"der",type:"pkcs1"});
 const n=big(Buffer.from(pub.export({format:"jwk"}).n,"base64url")),e=65537n;

 // A client wallet: TokenChallenge, token_input, blind.
 const name=Buffer.from("delivery.example:8443"),len=Buffer.from([0,name.length]);
 const challengeDigest=sha("sha256",Buffer.concat([Buffer.from([0,2]),len,name,Buffer.from([0]),len,name]));
 const keyID=Buffer.from(ca.issuerKeys[0].tokenKeyID,"base64url");
 const blindOne=()=>{
  const input=Buffer.concat([Buffer.from([0,2]),randomBytes(32),challengeDigest,keyID]);
  let r;do{r=big(randomBytes(256))%n;}while(r<2n);
  return {input,r,blinded:bytes(big(pssEncode(input))*modPow(r,e,n)%n,256)};
 };
 const body=(pending,issuedAt,token=secret)=>JSON.stringify({attester:"enrollment-token",blindedMessages:pending.map(p=>b64(p.blinded)),
  evidence:{token:b64(token)},issuedAt,tokenKeyID:ca.issuerKeys[0].tokenKeyID});
 const post=b=>call("POST","/v1/admission/tokens",{headers:{"content-type":"application/json"},body:b});
 const now=Math.floor(Date.now()/1000);
 const pending=[blindOne(),blindOne(),blindOne()];
 const ok=await post(body(pending,now));
 assert.equal(ok.status,200);
 assert.deepEqual(Object.keys(ok.body),["tokenKeyID","blindSignatures"]);
 const tokens=ok.body.blindSignatures.map((s,i)=>{
  const sig=bytes(big(Buffer.from(s,"base64url"))*modInv(pending[i].r,n)%n,256);
  assert.ok(verify("sha384",pending[i].input,{key:pub,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:48},sig),"finalized token verifies");
  return b64(Buffer.concat([pending[i].input,sig]));
 });
 assert.equal(tokens[0].length,472);
 // Replay, wrong secret, stale issuedAt: one undetailed 403.
 for(const b of [body(pending,now),body([blindOne()],now,randomBytes(32)),body([blindOne()],now-301)]){
  const r=await post(b);assert.equal(r.status,403);assert.equal(r.body.code,"circlepost.admission_rejected");
 }
 // 3 of 6 issued today; 4 more are rejected whole with Retry-After to the next UTC day.
 const day=await post(body([blindOne(),blindOne(),blindOne(),blindOne()],now));
 assert.equal(day.status,429);assert.equal(day.body.code,"circlepost.rate_limited");
 assert.ok(Number(day.headers.get("retry-after"))>0&&Number(day.headers.get("retry-after"))<=86400);
 // Malformed: non-canonical, too many, wrong type.
 assert.equal((await post(" "+body([blindOne()],now))).status,400);
 assert.equal((await post(body([1,2,3,4,5].map(blindOne),now))).status,400);
 assert.equal((await call("POST","/v1/admission/tokens",{headers:{"content-type":"text/plain"},body:"x"})).status,415);
 // A comma in Content-Type is a repeated field (CP-AP-001 §13): 400, not 415.
 const comma=await call("POST","/v1/admission/tokens",{headers:{"content-type":"application/json, application/json"},body:body([blindOne()],now)});
 assert.deepEqual([comma.status,comma.body.code],[400,"circlepost.invalid_request"]);
 // An unsigned provision with a valid token is still a proof failure first.
 const formation="AAECAwQFBgcICQoLDA0ODw";
 const unsigned=await call("PUT","/v1/formations/"+formation,{headers:{"content-type":"application/json","circlepost-admission-token":tokens[0]},body:"{}"});
 assert.equal(unsigned.status,401);
 // An encoding at or above the modulus is malformed (RFC 9474 §4.3).
 assert.equal((await post(body([{blinded:Buffer.alloc(256,0xff)}],now))).status,400);

 // Redemption on first provision: one valid token buys exactly one Circle.
 const provision=(token,mutate=x=>x)=>{
  const at=Math.floor(Date.now()/1000),members=[newMember(),newMember()],f=newFormation(origin,members,at),path="/v1/formations/"+f.formationID;
  const again=t=>call("PUT",path,{body:f.body,headers:mutate(Object.fromEntries([...signedHeaders(origin,members[0],{method:"PUT",target:path,body:f.body,created:at}),
   ...(t?[["CirclePost-Admission-Token",t]]:[])]))});
  return again(token).then(first=>({first,again}));
 };
 const refused=async token=>{const {first}=await provision(token);assert.deepEqual([first.status,first.body.code],[403,"circlepost.admission_required"]);};
 const altered=Buffer.from(tokens[1],"base64url");altered[10]^=1;
 await refused(null);await refused("x");await refused(altered.toString("base64url"));
 const {first,again}=await provision(tokens[0]);
 assert.equal(first.status,201,JSON.stringify(first.body));
 assert.equal((await again(null)).status,200,"an identical retry needs no token");
 await refused(tokens[0]);
 const restart=await fetch(started.control+"/restart",{method:"POST"});assert.equal(restart.status,200);
 await refused(tokens[0]);
 // The same token twice at once: one Circle.
 const race=await Promise.all([provision(tokens[1]),provision(tokens[1])]);
 assert.deepEqual(race.map(r=>r.first.status).sort(),[201,403]);
 // Two Circles this hour are the configured limit; the token stays unspent.
 const {first:full}=await provision(tokens[2]);
 assert.equal(full.status,503);assert.ok(Number(full.headers.get("retry-after"))>0&&Number(full.headers.get("retry-after"))<=3600);
 console.log(JSON.stringify({kind:"CP_CA_001_LOCAL_SELFTEST",runtime,node:process.version,checks,conformance:"NOT_RUN"}));
}finally{
 const stopped=new Promise(done=>server.once("exit",done));
 server.kill("SIGTERM");await stopped;
 rmSync(dir,{recursive:true,force:true});
}
