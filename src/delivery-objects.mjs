// The Delivery Service as a Worker with SQLite-backed Durable Objects: one
// namespace object per origin, one object per Circle and, with client admission,
// one issuing object. NOT imported by
// src/index.ts: the deployable Worker stays fail-closed. An entry that wants
// to run this must supply the clock and the settings itself; see
// local-provider/workerd/worker.mjs for the only one that exists.
//
//   Worker --resolve--> namespace object
//   Worker --request--> Circle object            (committed Circle)
//   Worker --issue--> admission object        (CP-CA-001, if configured)
//   Worker --provision--> namespace --commit--> Circle object   (first provision)
//
// The calls are Durable Object RPC on private bindings. There is no internal
// HTTP route, and no header or path reaches these methods from outside.
import {DurableObject} from "cloudflare:workers";
import {advertise,createIssuer,createTokenVerifier} from "./client-admission.mjs";
import {dispatch} from "./dispatch.mjs";
import {CircleExecution,NamespaceExecution} from "./executions.mjs";
import {viewRequest} from "./request-view.mjs";
import {workersRSA} from "./workers-rsa.mjs";

/**
 * `settings(env)` returns {origin, offer, capabilities, admission?, aliases?}
 * and `clock(env)` a ClockSample (src/delivery-store.d.mts). `env` binds
 * NAMESPACE, CIRCLES and ADMISSION to the three returned classes. `admission`
 * contains the issuer's private keys and turns CP-CA-001 on.
 */
export function deliveryService({settings,clock}){
 const namespaceOf=env=>env.NAMESPACE.get(env.NAMESPACE.idFromName(settings(env).origin));
 const circleOf=(env,circleID)=>env.CIRCLES.get(env.CIRCLES.idFromName(circleID));

 const authorityOf=env=>new URL(settings(env).origin).host;

 class NamespaceObject extends DurableObject{
  #execution;
  constructor(ctx,env){
   super(ctx,env);
   const {offer,admission}=settings(env);
   this.#execution=new NamespaceExecution(ctx.storage,()=>clock(env),offer,{
    deliver:(target,envelope)=>circleOf(env,target.circleID).commitReserved(target,envelope),
    retire:target=>circleOf(env,target.circleID).retire(target),
    admission:admission?{verifyToken:createTokenVerifier(admission,authorityOf(env),workersRSA(admission.keys)),newCirclesPerHour:admission.newCirclesPerHour}:null
   });
  }
  genesis(){return this.#execution.genesis();}
  resolve(route){return this.#execution.resolve(route);}
  provision(envelope){return this.#execution.provision(envelope);}
  retire(circleID){return this.#execution.retire(circleID);}
 }

 class CircleObject extends DurableObject{
  #execution=null;#target=null;
  // The namespace supplies both identifiers; one object never serves two.
  #for({circleID,formationID}){
   if(!this.#execution){
    this.#execution=new CircleExecution(this.ctx.storage,()=>clock(this.env),{circleID,formationID,offer:settings(this.env).offer});
    this.#target={circleID,formationID};
   }
   if(this.#target.circleID!==circleID||this.#target.formationID!==formationID)throw Error("Circle object scope mismatch");
   return this.#execution;
  }
  handle(target,envelope){return this.#for(target).handle(envelope);}
  commitReserved(target,envelope){return this.#for(target).commitReserved(envelope);}
  retire(target){return this.#for(target).retire();}
 }

 // Apart from the namespace, so that no storage holds both a credential and
 // a redeemed token (CP-CA-001 §6).
 class AdmissionObject extends DurableObject{
  #issue;
  constructor(ctx,env){
   super(ctx,env);
   const {admission}=settings(env);
   this.#issue=createIssuer(admission,ctx.storage,authorityOf(env),()=>clock(env),workersRSA(admission.keys));
  }
  issue(raw){return this.#issue(raw);}
 }

 return {
  NamespaceObject,CircleObject,AdmissionObject,
  /** Operator-only; never reachable from `fetch`. */
  genesis:env=>namespaceOf(env).genesis(),
  fetch(request,env){
   const {origin,capabilities,admission,aliases}=settings(env);
   return dispatch(viewRequest(request,origin,aliases),{origin,discovery:admission?advertise(capabilities,admission):capabilities,
    issue:admission?raw=>env.ADMISSION.get(env.ADMISSION.idFromName(origin)).issue(raw):null,
    namespace:{resolve:route=>namespaceOf(env).resolve(route),provision:envelope=>namespaceOf(env).provision(envelope)},
    circle:(target,envelope)=>circleOf(env,target.circleID).handle(target,envelope)});
  }
 };
}
