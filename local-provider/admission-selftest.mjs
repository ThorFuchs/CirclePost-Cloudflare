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
import {request as httpRequest} from "node:http";
import {createInterface} from "node:readline";
import {fileURLToPath} from "node:url";
import {createIssuer} from "../src/client-admission.mjs";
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
/** Sends header lines as given, including repeated names. */
function send(method,target,lines,body){
 checks++;
 return new Promise((done,fail)=>{
  const url=new URL(base),req=httpRequest({host:url.hostname,port:url.port,method,path:target,setHost:false,agent:false,
   headers:["Host",url.host,...(body&&!lines.some(([n])=>n==="Transfer-Encoding")?["Content-Length",String(body.length)]:[]),...lines.flat()]},res=>{
   const chunks=[];res.on("data",c=>chunks.push(c));
   res.on("end",()=>done({status:res.statusCode,body:JSON.parse(Buffer.concat(chunks).toString("utf8"))}));
  });
  req.on("error",fail);req.end(body);
 });
}
const field=(...tokens)=>tokens.map(t=>["CirclePost-Admission-Token",t]);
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
 // Message framing (CP-AP-001 §13). Chunked content is fine: the replayed
 // request is judged by its body.
 const chunked=await send("POST","/v1/admission/tokens",[["Content-Type","application/json"],["Transfer-Encoding","chunked"]],Buffer.from(body(pending,now)));
 assert.deepEqual([chunked.status,chunked.body.code],[403,"circlepost.admission_rejected"]);
 // HTTP libraries refuse most malformed messages, so these enter at the issuer,
 // with storage that only records that the request passed every earlier check.
 const reached=0,wellFormed=body([blindOne()],now),size=Buffer.byteLength(wellFormed);
 const issue=createIssuer({keys:[],issuance:{maxTokensPerRequest:4}},{sql:{exec(){}},transactionSync:()=>({status:reached})},"delivery.example:8443",null,null);
 for(const [lines,status] of [[[],reached],[[["Content-Length",size]],reached],[[["Transfer-Encoding","chunked"]],reached],
  [[["Content-Length",size],["Content-Length",size]],400],[[["Content-Length",size+", "+size]],400],[[["Content-Length","0"+size]],400],
  [[["Content-Length","+"+size]],400],[[["Content-Length",size+1]],400],[[["Content-Length",size-1]],400],
  [[["Content-Length",size],["Transfer-Encoding","chunked"]],400],[[["Transfer-Encoding","chunked"],["Transfer-Encoding","chunked"]],400],
  [[["Content-Length","16385"]],413],[[["CirclePost-Message-ID","x"]],400]]){
  const answer=await issue({body:new Blob([wellFormed]).stream(),
   headerOccurrences:[["Host","delivery.example:8443"],["Content-Type","application/json"],...lines.map(([n,v])=>[n,String(v)])]});
  assert.equal(answer.status,status,JSON.stringify(lines));
 }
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
  return again(token).then(first=>({first,again,members,f,path}));
 };
 const refused=async token=>{const {first}=await provision(token);assert.deepEqual([first.status,first.body.code],[403,"circlepost.admission_required"]);};
 const altered=Buffer.from(tokens[1],"base64url");altered[10]^=1;
 await refused(null);await refused("x");await refused(altered.toString("base64url"));
 // The field is evaluated after the proof and the descriptor (CP-CA-001 §5.1),
 // whatever it contains, and must occur exactly once.
 {
  const at=Math.floor(Date.now()/1000),members=[newMember(),newMember()];
  const attempt=async(lines,{issued=at,created=at,alter=x=>x}={})=>{
   const f=newFormation(origin,members,issued),target="/v1/formations/"+f.formationID;
   const r=await send("PUT",target,[...alter(signedHeaders(origin,members[0],{method:"PUT",target,body:f.body,created})),...lines],f.body);
   return [r.status,r.body.code.replace("circlepost.","")];
  };
  const unproven=h=>h.filter(([n])=>n.startsWith("Content-"));
  const forged=h=>h.map(([n,v])=>n==="Signature"?[n,"cp=:"+randomBytes(64).toString("base64")+":"]:[n,v]);
  for(const lines of [[],field("x"),field(""),field(tokens[0],tokens[0]),field(tokens[0]+", "+tokens[0]),field(tokens[0]+"="),field("x".repeat(4000))]){
   assert.deepEqual(await attempt(lines),[403,"admission_required"]);
   assert.deepEqual(await attempt(lines,{alter:unproven}),[401,"authentication_required"]);
   assert.deepEqual(await attempt(lines,{alter:forged}),[401,"authentication_failed"]);
   assert.deepEqual(await attempt(lines,{created:at-400}),[401,"signature_expired"]);
   assert.deepEqual(await attempt(lines,{issued:at+3000}),[422,"semantic_error"]);
  }
 }
 const {first,again,members,f,path}=await provision(tokens[0]);
 assert.equal(first.status,201,JSON.stringify(first.body));
 assert.equal((await again(null)).status,200,"an identical retry needs no token");
 // Every other request ignores the field, also when it is malformed or repeated.
 for(const lines of [field("x"),field("x","y"),field(tokens[1])]){
  const signed=(m,method,target,body)=>send(method,target,[...signedHeaders(origin,m,{method,target,body,created:Math.floor(Date.now()/1000)}),...lines],body);
  assert.equal((await signed(members[0],"PUT",path,f.body)).status,200,"provision retry");
  for(const m of members)assert.ok([200,202].includes((await signed(m,"POST",path+"/activation",f.confirmation)).status),"activation");
  assert.equal((await signed(members[1],"GET","/v1/circles/"+first.body.circleID+"/head")).status,200,"head");
  assert.equal((await send("GET","/v1/capabilities",lines)).status,200,"discovery");
  // CP-AP-001 §13 names issuance no exception: the request is judged by its body.
  const issuance=await send("POST","/v1/admission/tokens",[["Content-Type","application/json"],...lines],Buffer.from(body(pending,now)));
  assert.deepEqual([issuance.status,issuance.body.code],[403,"circlepost.admission_rejected"],"a replayed issuance request");
 }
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
