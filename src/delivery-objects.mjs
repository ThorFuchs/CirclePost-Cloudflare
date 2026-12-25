// The Delivery Service as a Worker with SQLite-backed Durable Objects: one
// namespace object per origin, one object per Circle and, with client admission,
// one issuing object. src/worker.mjs is the deployable entry,
// local-provider/workerd/worker.mjs the one of the local test harness.
//
//   Worker --resolve--> namespace object
//   Worker --request--> Circle object            (committed Circle)
//   Worker --issue--> admission object        (CP-CA-001, if configured)
//   Worker --provision--> namespace --commit--> Circle object   (first provision)
//   alarm --> Circle object --retire--> namespace object        (cleanup)
//
// The calls are Durable Object RPC on private bindings. There is no internal
// HTTP route, and no header or path reaches these methods from outside.
import {DurableObject} from "cloudflare:workers";
import {advertise,createIssuer,createTokenVerifier} from "./client-admission.mjs";
import {dispatch} from "./dispatch.mjs";
import {CircleExecution,NamespaceExecution} from "./executions.mjs";
import {viewRequest} from "./request-view.mjs";
import {workersRSA} from "./workers-rsa.mjs";

// CP-RT-001 §4 asks for cleanup at least every 24 hours. Half of that leaves
// room for a late alarm. Expired messages are refused at once in any case, so a
// busy Circle doesn't need an alarm for each of them.
const CLEANUP_SECONDS=43200;

/**
 * `settings(env)` returns or resolves to {origin, offer, capabilities,
 * admission?, aliases?, cleanupSeconds?}, and `clock(env)` returns a ClockSample
 * (src/delivery-store.d.mts). `env` binds NAMESPACE, CIRCLES and ADMISSION to
 * the three returned classes. `admission` turns CP-CA-001 on. `issuer(env)` adds
 * the private keys and the credentials, and only the admission object asks for it.
 */
export function deliveryService({settings,clock,issuer=async env=>(await settings(env)).admission}){
 const authority=origin=>new URL(origin).host;
 const namespaceOf=async env=>env.NAMESPACE.get(env.NAMESPACE.idFromName((await settings(env)).origin));
 const circleOf=(env,circleID)=>env.CIRCLES.get(env.CIRCLES.idFromName(circleID));
 const admissionOf=async env=>env.ADMISSION.get(env.ADMISSION.idFromName((await settings(env)).origin));

 const verifiers=new WeakMap();
 async function verifyToken(env,raw,now){
  const {origin,admission}=await settings(env);
  if(!verifiers.has(admission))verifiers.set(admission,createTokenVerifier(admission,authority(origin),workersRSA(admission.keys)));
  return verifiers.get(admission)(raw,now);
 }

 class NamespaceObject extends DurableObject{
  #execution;
  async #open(){
   const {offer,admission}=await settings(this.env),env=this.env;
   return this.#execution??=new NamespaceExecution(this.ctx.storage,()=>clock(env),offer,{
    deliver:(target,envelope)=>circleOf(env,target.circleID).commitReserved(target,envelope),
    retire:target=>circleOf(env,target.circleID).retire(target),
    admission:admission?{verifyToken:(raw,now)=>verifyToken(env,raw,now),newCirclesPerHour:admission.newCirclesPerHour}:null
   });
  }
  async genesis(){return (await this.#open()).genesis();}
  async resolve(route){return (await this.#open()).resolve(route);}
  async provision(envelope){return (await this.#open()).provision(envelope);}
  async retire(circleID){return (await this.#open()).retire(circleID);}
 }

 class CircleObject extends DurableObject{
  #execution=null;#target=null;#scheduled=false;
  // The namespace supplies both identifiers; one object never serves two.
  async #for({circleID,formationID}){
   const {offer}=await settings(this.env);
   if(!this.#execution){
    this.#execution=new CircleExecution(this.ctx.storage,()=>clock(this.env),{circleID,formationID,offer});
    this.#target={circleID,formationID};
   }
   if(this.#target.circleID!==circleID||this.#target.formationID!==formationID)throw Error("Circle object scope mismatch");
   return this.#execution;
  }
  async #schedule(seconds){
   const {cleanupSeconds=CLEANUP_SECONDS}=await settings(this.env);
   const wait=Math.min(cleanupSeconds,Math.max(seconds??cleanupSeconds,cleanupSeconds/12));
   await this.ctx.storage.setAlarm(Date.now()+wait*1000);
  }
  // Normally the alarm is there. This finds a Circle that lost it.
  async #ensureScheduled(){
   if(this.#scheduled)return;
   if(await this.ctx.storage.getAlarm()===null)await this.#schedule();
   this.#scheduled=true;
  }
  async handle(target,envelope){
   await this.#ensureScheduled();
   return (await this.#for(target)).handle(envelope);
  }
  async commitReserved(target,envelope){
   await this.#ensureScheduled();
   return (await this.#for(target)).commitReserved(envelope);
  }
  async retire(target){return (await this.#for(target)).retire();}
  /**
   * Cleanup for this Circle, also when nobody asks for it. The next alarm is set
   * first and errors end here, because the platform gives up after six failed
   * attempts. An alarm is only a trigger: the store reads the clock itself.
   */
  async alarm(){
   await this.#schedule();
   try{
    const circleID=this.ctx.id.name,namespace=await namespaceOf(this.env);
    const found=await namespace.resolve({circleID});
    if(found.phase==="absent")return await this.ctx.storage.deleteAlarm();
    if(found.kind==="denied")return;
    const cleaned=await (await this.#for({circleID,formationID:found.formationID})).cleanup();
    // A store that is already sealed doesn't open. Then the namespace missed the
    // answer, and asking it again is safe.
    if(cleaned.kind!=="cleaned"||cleaned.retire){
     // The namespace keeps an uncertain reservation; its data still ends here.
     const result=found.phase==="committed"?await namespace.retire(circleID):await this.retire(found);
     if(result.kind==="retired"||result.kind==="retirement-sealed")await this.ctx.storage.deleteAlarm();
     else if(result.kind==="retirement-deferred")await this.#schedule(0);
     return;
    }
    await this.#schedule(cleaned.next===null?undefined:cleaned.next-cleaned.now);
   }catch{}
  }
 }

 // Apart from the namespace, so that no storage holds both a credential and
 // a redeemed token (CP-CA-001 §6).
 class AdmissionObject extends DurableObject{
  #issue=null;#admission=null;
  async issue(raw){
   const admission=await issuer(this.env),{origin}=await settings(this.env);
   if(this.#admission!==admission){
    this.#issue=createIssuer(admission,this.ctx.storage,authority(origin),()=>clock(this.env),workersRSA(admission.keys));
    this.#admission=admission;
   }
   return this.#issue(raw);
  }
 }

 return {
  NamespaceObject,CircleObject,AdmissionObject,
  /** Operator-only; never reachable from `fetch`. */
  genesis:async env=>(await namespaceOf(env)).genesis(),
  /** Whether the namespace exists and serves. */
  async serves(env){return (await (await namespaceOf(env)).resolve({circleID:"A".repeat(22)})).kind!=="denied";},
  async fetch(request,env){
   const {origin,capabilities,admission,aliases}=await settings(env);
   return dispatch(viewRequest(request,origin,aliases),{origin,discovery:admission?advertise(capabilities,admission):capabilities,
    issue:admission?async raw=>(await admissionOf(env)).issue(raw):null,
    namespace:{resolve:async route=>(await namespaceOf(env)).resolve(route),provision:async envelope=>(await namespaceOf(env)).provision(envelope)},
    circle:(target,envelope)=>circleOf(env,target.circleID).handle(target,envelope)});
  }
 };
}
