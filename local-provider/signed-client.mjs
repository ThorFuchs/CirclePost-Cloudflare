// Test client for the local harness: an independent signer built on Node's
// OpenSSL (node:crypto), so the provider's verifier is checked against code it
// does not share. Synthetic opaque payloads and commitments, no MLS. Keys are
// random and live only in this process. The full client is CirclePost-SDK.
import {createHash,generateKeyPairSync,randomBytes,sign} from "node:crypto";

const sha256=b=>createHash("sha256").update(b).digest();
export const newID=()=>randomBytes(16).toString("base64url");
function canonical(v){
 if(Array.isArray(v))return "["+v.map(canonical).join(",")+"]";
 if(v!==null&&typeof v==="object")return "{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canonical(v[k])).join(",")+"}";
 return JSON.stringify(v);
}
export function newMember(){
 const {privateKey,publicKey}=generateKeyPairSync("ed25519");
 return {memberID:newID(),keyID:newID(),privateKey,publicKey:publicKey.export({format:"der",type:"spki"}).subarray(-32).toString("base64url")};
}
export const newMessageID=now=>"m1."+now+"."+newID();

/** A provision body for `members`; the first one is the creator. */
export function newFormation(origin,members,now){
 const descriptor={formationProfile:"circlepost-formation-async-v1",formationID:newID(),deliveryOrigin:origin,creatorMemberID:members[0].memberID,
  issuedAt:now,expiresAt:now+86400,
  roster:members.map(m=>({memberID:m.memberID,authorizationKey:{keyID:m.keyID,algorithm:"ed25519",publicKey:m.publicKey}})).sort((a,b)=>a.memberID<b.memberID?-1:1)};
 const formationContextCommitment=randomBytes(32).toString("base64url");
 const rosterCommitment=sha256("CirclePost/1/roster-commitment\0"+canonical({descriptor,formationContextCommitment})).toString("base64url");
 return {formationID:descriptor.formationID,rosterCommitment,
  body:Buffer.from(canonical({...descriptor,formationContextCommitment,rosterCommitment})),
  confirmation:Buffer.from(JSON.stringify({formationID:descriptor.formationID,rosterCommitment}))};
}

/** RFC 9421 headers of one CirclePost request, as an ordered list of pairs. */
export function signedHeaders(origin,member,{method,target,body,messageID,created,expires=created+120,nonce=newID()}){
 const components=['"@method"','"@target-uri"','"circlepost-member-id"'];
 const lines=['"@method": '+method,'"@target-uri": '+origin+target,'"circlepost-member-id": '+member.memberID];
 const headers=[["CirclePost-Member-ID",member.memberID]];
 if(body){
  const digest="sha-256=:"+sha256(body).toString("base64")+":",type=messageID?"application/octet-stream":"application/json";
  components.push('"content-digest";sf','"content-type"');
  lines.push('"content-digest";sf: '+digest,'"content-type": '+type);
  headers.push(["Content-Digest",digest],["Content-Type",type]);
 }
 if(messageID){
  components.push('"circlepost-message-id"');lines.push('"circlepost-message-id": '+messageID);
  headers.push(["CirclePost-Message-ID",messageID]);
 }
 const params="("+components.join(" ")+");created="+created+";expires="+expires+';keyid="'+member.keyID+'";nonce="'+nonce+'";tag="circlepost-v1"';
 lines.push('"@signature-params": '+params);
 const signature=sign(null,Buffer.from(lines.join("\n"),"latin1"),member.privateKey).toString("base64");
 headers.push(["Signature-Input","cp="+params],["Signature","cp=:"+signature+":"]);
 return headers;
}
