// Entry for a short trial on Cloudflare's network. NOT the deployable Worker:
// src/index.ts stays fail-closed. Synthetic data only.
// The clock is the platform's wall clock. It is asserted here, not qualified.
import capabilities from "../vendor/circlepost-spec/capabilities-core.json";
import {deliveryService} from "../src/delivery-objects.mjs";
import {validateServiceOffer} from "../src/service-offer.mjs";

const cache=new WeakMap();
function settings(env){
 if(!cache.has(env)){
  const l=capabilities.limits;
  cache.set(env,{origin:env.ORIGIN,capabilities,admission:null,aliases:new Set(),offer:validateServiceOffer({
   origin:env.ORIGIN,retentionSeconds:l.minimumRetentionSeconds,maxRetainedMessages:l.maxRetainedMessages,
   maxRetainedPayloadBytes:l.maxRetainedPayloadBytes,dataRequestsPerMemberPerMinute:l.dataRequestsPerMemberPerMinute,
   controlRequestsPerMemberPerMinute:l.controlRequestsPerMemberPerMinute,newAppendsPerMemberPerDay:l.newAppendsPerMemberPerDay,
   ...capabilities.namespaceCapacity})});
 }
 return cache.get(env);
}
const service=deliveryService({settings,clock:()=>({now:Math.floor(Date.now()/1000),trustworthy:true,executionQualified:true})});
export const {NamespaceObject,CircleObject}=service;

const plain=(status,text="")=>new Response(text,{status,headers:{"Cache-Control":"no-store"}});
async function isOperator(request,env){
 const key=request.headers.get("X-Trial-Operator")??"";
 const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(key)));
 const expected=Uint8Array.from(env.OPERATOR_KEY_SHA256.match(/../g),h=>parseInt(h,16));
 return expected.length===32&&crypto.subtle.timingSafeEqual(digest,expected);
}
export default {
 async fetch(request,env){
  // The trial ends by itself, also if nobody removes the Worker.
  if(!(Date.now()/1000<Number(env.NOT_AFTER)))return plain(503,"The trial has ended.");
  // Genesis is an operator action, outside the CirclePost surface.
  if(request.method==="POST"&&new URL(request.url).pathname==="/trial/genesis"){
   if(!await isOperator(request,env))return plain(404);
   try{await service.genesis(env);}catch{return plain(409);}
   return plain(200,"created");
  }
  return service.fetch(request,env);
 }
};
