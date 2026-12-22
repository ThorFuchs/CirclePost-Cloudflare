// Entry for the local workerd run. LOCAL TEST HARNESS ONLY, DO NOT DEPLOY.
// It supplies what the deployable Worker does not have: a clock that is
// asserted, not qualified, and settings from launch.mjs.
import {deliveryService} from "../../src/delivery-objects.mjs";

const parsed=new WeakMap();
function settings(env){
 if(!parsed.has(env))parsed.set(env,{...env.SETTINGS,aliases:new Set(env.SETTINGS.aliases)});
 return parsed.get(env);
}
const clock=env=>({now:Math.floor(Date.now()/1000)+env.SETTINGS.clockOffset,trustworthy:true,executionQualified:true});
const service=deliveryService({settings,clock});
export const {NamespaceObject,CircleObject,AdmissionObject}=service;

export default {
 async fetch(request,env){
  const response=await service.fetch(request,env);
  // Method, target, status and problem code only, one line per request.
  let code;
  if(response.headers.get("content-type")==="application/problem+json")code=(await response.clone().json()).code;
  console.log(JSON.stringify({kind:"request",method:request.method,target:request.url.replace(/^[a-z]+:\/\/[^/]*/,""),status:response.status,...(code?{code}:{})}));
  return response;
 }
};
/** Served on a socket of its own, which only launch.mjs opens and calls. */
export const operator={
 async fetch(request,env){
  await service.genesis(env);
  return new Response(null,{status:204});
 }
};
