// The deployable Worker: the CirclePost Delivery Service under /v1, and one page for
// the operator at /setup. Until the operator has set it up, every /v1 request gets 503.
// The clock is the wall clock of the platform. Whether that is good enough, and
// everything else CP-BR-001 §6 asks for, is for the operator to decide. No
// conformance or qualification follows from this code.
import capabilities from "../vendor/circlepost-spec/capabilities-core.json" with {type:"json"};
import {deliveryService} from "./delivery-objects.mjs";
import {unavailable} from "./dispatch.mjs";
import {offerFromCapabilities} from "./service-offer.mjs";
import {SETTINGS_SECONDS,SetupObject} from "./setup.mjs";
import {setupPage} from "./setup-page.mjs";

// The bounds of CP-CA-001 §2, as in the guide of CirclePost-Server.
const ISSUANCE=Object.freeze({maxTokensPerRequest:8,tokensPerCredentialPerDay:20,requestsPerMinute:600});
const NEW_CIRCLES_PER_HOUR=100;

const setupOf=env=>env.SETUP.get(env.SETUP.idFromName("setup"));
/** Reads again after five minutes; a failed or empty answer is not kept. */
function remembered(read){
 let value=null,until=0;
 return {
  async get(env){
   if(value===null||Date.now()>=until){
    value=null;
    const fresh=await read(env);
    value=fresh;until=Date.now()+SETTINGS_SECONDS*1000;
   }
   return value;
  },
  forget(){value=null;}
 };
}
const settings=remembered(async env=>{
 const s=await setupOf(env).read();
 // Another edition or other limits need a new service, never a silent change.
 if(!s||JSON.stringify(s.offer)!==JSON.stringify(offerFromCapabilities(capabilities,s.origin)))throw Error("not set up for this version");
 return {origin:s.origin,offer:s.offer,capabilities,aliases:new Set(),
  admission:s.keys&&{keys:s.keys,advertised:s.keys.filter(k=>k.advertised),issuance:ISSUANCE,newCirclesPerHour:NEW_CIRCLES_PER_HOUR}};
});
const issuer=remembered(async env=>({...(await settings.get(env)).admission,...await setupOf(env).issuer()}));

const service=deliveryService({settings:settings.get,issuer:issuer.get,
 clock:()=>({now:Math.floor(Date.now()/1000),trustworthy:true,executionQualified:true})});
export const {NamespaceObject,CircleObject}=service;
export class AdmissionObject extends service.AdmissionObject{
 /** A new or blocked access code counts at once. */
 refresh(){issuer.forget();}
}
export {SetupObject};

// Set up is for good, so a Worker asks only until the answer is yes.
let ready=false;
async function isReady(env){return ready||=(await setupOf(env).read())?.ready===true;}

const operator={
 isReady,
 async setUp(env,origin){
  if(env.CLIENT_ADMISSION!=="enrollment-token"&&env.CLIENT_ADMISSION!=="none")throw Error("CLIENT_ADMISSION must be enrollment-token or none");
  const setup=setupOf(env),offer=offerFromCapabilities(capabilities,origin);
  const pinned=await setup.pin(origin,offer,env.CLIENT_ADMISSION==="enrollment-token");
  if(pinned!==origin)return {origin:pinned,code:null,elsewhere:true};
  // A first attempt may have ended halfway.
  try{await service.genesis(env);}catch(error){if(!await service.serves(env))throw error;}
  return {origin,code:await setup.open()};
 },
 async state(env){
  const s=await setupOf(env).read();
  return {origin:s.origin,admission:s.keys!==null,codes:await setupOf(env).codes()};
 },
 async addCode(env){const code=await setupOf(env).addCode();await this.refresh(env);return code;},
 async revokeCode(env,value){const found=await setupOf(env).revokeCode(value);if(found)await this.refresh(env);return found;},
 async refresh(env){await env.ADMISSION.get(env.ADMISSION.idFromName((await settings.get(env)).origin)).refresh();}
};

export default {
 async fetch(request,env){
  const {pathname,origin}=new URL(request.url);
  if(pathname==="/setup")return setupPage(request,env,operator);
  if(pathname==="/"&&request.method==="GET")return Response.redirect(origin+"/setup",302);
  try{
   if(!await isReady(env))return unavailable();
   return await service.fetch(request,env);
  }catch{return unavailable();}
 }
};
