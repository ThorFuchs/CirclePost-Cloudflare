/** AC-04 design-only classifier. Caller supplies facts from a qualified
 * authenticated, bounded, duplicate-key-rejecting native reply parser.
 * Does not perform HTTP, establish TLS, validate SDK registration or log.
 * Unknown/ambiguous responses cannot remove a subscription.
 */
import type { NativeOutcome } from "./push-protection.ts";
export const NATIVE_TARGET_PROFILE="circlepost-native-target-v1";
export const NATIVE_MAX_REPLY_BYTES=16384;
export const NATIVE_TIMEOUT_MS=10000;
type Reply={status:number;byteCount:number;body:unknown;authenticated:boolean;strictlyParsed:boolean};
function object(x:unknown):x is Record<string,unknown>{return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function valid(r:Reply){return r.authenticated===true&&r.strictlyParsed===true&&Number.isSafeInteger(r.status)&&Number.isSafeInteger(r.byteCount)&&r.byteCount>=0&&r.byteCount<=NATIVE_MAX_REPLY_BYTES;}
export function classifyAPNs(r:Reply):NativeOutcome{
 if(!valid(r))return "transient";
 if(r.status===200&&r.byteCount===0&&r.body===null)return "accepted";
 if(r.status!==410||r.byteCount===0||!object(r.body)||Object.keys(r.body).sort().join(",")!=="reason,timestamp")return "transient";
 const {reason,timestamp}=r.body;
 if((reason==="Unregistered"||reason==="ExpiredToken")&&typeof timestamp==="number"&&Number.isSafeInteger(timestamp)&&timestamp>=0)return {kind:"invalid",platform:"apns",invalidatedAtMs:timestamp};
 return "transient";
}
export function classifyFCM(r:Reply,projectID:string):NativeOutcome{
 if(!valid(r)||!object(r.body)||r.byteCount===0||!/^[a-z][a-z0-9-]{4,29}$/.test(projectID))return "transient";
 if(r.status===200&&Object.keys(r.body).length===1&&typeof r.body.name==="string"&&r.body.name.startsWith("projects/"+projectID+"/messages/")&&/^[A-Za-z0-9_:%.-]+$/.test(r.body.name.slice(("projects/"+projectID+"/messages/").length)))return "accepted";
 if(r.status!==404||Object.keys(r.body).length!==1||!object(r.body.error))return "transient";
 const e=r.body.error;
 if(e.code!==404||e.status!=="NOT_FOUND"||!Array.isArray(e.details)||e.details.length!==1||!object(e.details[0]))return "transient";
 if(Object.keys(e).some(k=>!["code","status","message","details"].includes(k)))return "transient";
 const detail=e.details[0];if(Object.keys(detail).sort().join(",")!=="@type,errorCode")return "transient";
 return detail["@type"]==="type.googleapis.com/google.firebase.fcm.v1.FcmError"&&detail.errorCode==="UNREGISTERED"?{kind:"invalid",platform:"fcm"}:"transient";
}
