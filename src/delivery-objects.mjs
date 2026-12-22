// The Delivery Service as a Worker with SQLite-backed Durable Objects: one
// namespace object per origin and one object per Circle. NOT imported by
// src/index.ts: the deployable Worker stays fail-closed. An entry that wants
// to run this must supply the clock and the settings itself; see
// local-provider/workerd/worker.mjs for the only one that exists.
//
//   Worker --resolve--> namespace object
//   Worker --request--> Circle object            (committed Circle)
//   Worker --provision--> namespace --commit--> Circle object   (first provision)
//
// The calls are Durable Object RPC on private bindings. There is no internal
// HTTP route, and no header or path reaches these methods from outside.
import {DurableObject} from "cloudflare:workers";
import {dispatch} from "./dispatch.mjs";
import {CircleExecution,NamespaceExecution} from "./executions.mjs";
import {viewRequest} from "./request-view.mjs";

/**
 * `settings(env)` returns {origin, offer, discovery, aliases?} and `clock(env)`
 * a ClockSample (src/delivery-store.d.mts). `env` binds NAMESPACE and CIRCLES
 * to the two returned classes.
 */
export function deliveryService({settings,clock}){
 const namespaceOf=env=>env.NAMESPACE.get(env.NAMESPACE.idFromName(settings(env).origin));
 const circleOf=(env,circleID)=>env.CIRCLES.get(env.CIRCLES.idFromName(circleID));

 class NamespaceObject extends DurableObject{
  #execution;
  constructor(ctx,env){
   super(ctx,env);
   this.#execution=new NamespaceExecution(ctx.storage,()=>clock(env),settings(env).offer,{
    deliver:(target,envelope)=>circleOf(env,target.circleID).commitReserved(target,envelope),
    retire:target=>circleOf(env,target.circleID).retire(target)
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

 return {
  NamespaceObject,CircleObject,
  /** Operator-only; never reachable from `fetch`. */
  genesis:env=>namespaceOf(env).genesis(),
  fetch(request,env){
   const {origin,discovery,aliases}=settings(env);
   return dispatch(viewRequest(request,origin,aliases),{origin,discovery,
    namespace:{resolve:route=>namespaceOf(env).resolve(route),provision:envelope=>namespaceOf(env).provision(envelope)},
    circle:(target,envelope)=>circleOf(env,target.circleID).handle(target,envelope)});
  }
 };
}
