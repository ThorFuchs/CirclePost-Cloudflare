// The requests that all CirclePost implementations share
// (vendor/circlepost-spec/http-request-cases.json, CP-E10 to CP-E12), against
// the real store and token issuer in the runtime of CIRCLEPOST_LOCAL_RUNTIME.
// The field lines enter at their request entries, because an HTTP library may
// combine or refuse them. No conformance claim.
import assert from "node:assert/strict";
import {createPrivateKey} from "node:crypto";
import {readFileSync} from "node:fs";
import {SHORTEST,runtime,startStore} from "./boundary-harness.mjs";
import {newMember} from "./signed-client.mjs";

const {verifier,requests,cases,testPrivateSeedHex}=JSON.parse(readFileSync(new URL("../vendor/circlepost-spec/http-request-cases.json",import.meta.url),"utf8"));
const {origin,now,circleID,memberID,keyID,publicKey}=verifier;
// PKCS #8 of the published RFC 8032 test seed. It signs only the formation.
const privateKey=createPrivateKey({key:Buffer.from("302e020100300506032b657004220420"+testPrivateSeedHex,"hex"),format:"der",type:"pkcs8"});
const {run,stop,sql,active}=await startStore(origin);

const octets=lines=>lines.reduce((n,[name,value])=>n+name.length+value.length,0);
function requestOf({request,remove,add,contentHex,contentSize,padHeadersTo}){
 const {method,target,...base}=requests[request],removed=new Set(remove.map(n=>n.toLowerCase()));
 const headers=[...base.headers.filter(([n])=>!removed.has(n.toLowerCase())),...add];
 if(padHeadersTo!==undefined)headers.push(["X-Padding","a".repeat(padHeadersTo-octets(headers)-"X-Padding".length)]);
 const body=contentSize===undefined?Buffer.from(contentHex??base.contentHex,"hex"):Buffer.alloc(contentSize,"x");
 return {method,target,headers,body:body.toString("base64")};
}
const state=()=>sql(["SELECT head_sequence,(SELECT count(*) FROM request_nonces) AS nonces,"+
 "(SELECT count(*) FROM authorization_key_rotations) AS rotations FROM circle_meta"]);
// What the three operations answer to a request that passes every check.
const accepted={append:201,head:200,rotation:201};

try{
 const failures=[];
 for(const entry of cases)try{
  if(entry.request==="admission"){
   // The token key and evidence are invented, so a request that passes every
   // HTTP check is counted and then rejected (CP-CA-001 §4.1).
   assert.deepEqual(await run({op:"issue",now,origin,request:requestOf(entry)}),entry.status===null?
    {status:403,code:"circlepost.admission_rejected",counted:1}:{status:entry.status,code:entry.code,counted:0});
   continue;
  }
  await active(now,SHORTEST,{circleID,members:[{memberID,keyID,publicKey,privateKey},newMember()]});
  // The Append of the fixture follows sequence 41.
  await sql(["UPDATE circle_meta SET head_sequence='41',retention_floor='42' WHERE singleton=1"]);
  assert.ok((await run({op:"open"})).opened);
  const before=await state(),r=await run({op:"request",now,request:requestOf(entry)});
  assert.deepEqual([r.status,r.body.code??null],entry.status===null?[accepted[entry.request],null]:[entry.status,entry.code]);
  // A refused proof is never admitted and spends no nonce (CP-AP-001 §15).
  if(entry.status!==null)assert.deepEqual(await state(),before);
 }catch(error){failures.push(entry.id+": "+error.message);}
 assert.deepEqual(failures,[]);
 console.log(JSON.stringify({kind:"CP_REQUEST_CASES_LOCAL_SELFTEST",runtime,node:process.version,total:cases.length,
  accepted:cases.filter(c=>c.status===null).length,conformance:"NOT_RUN"}));
}finally{await stop();}
