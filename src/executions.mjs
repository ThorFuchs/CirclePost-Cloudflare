// Owners of one component execution over one storage: the namespace of an
// origin, or one Circle. They replace a revoked component by a fresh one and
// finish its restart audit before use. A component that only answered 503
// because an audit was incomplete must be kept: its audit cursor is in memory,
// and a new component would start again from the first row.
import {NamespaceAdmission,initializeFreshNamespace,generateCircleID} from "./namespace-admission.mjs";
import {DeliveryStore} from "./delivery-store.mjs";
import {rawFromOwnedEnvelope} from "./first-provision.mjs";
import {unavailable} from "./dispatch.mjs";

// Audit cuts per request (128 rows each). A larger backlog answers 503 and
// continues with the next request.
export const RECONCILE_STEPS=128;
const denied=Object.freeze({kind:"denied",status:503,code:"circlepost.delivery_service_unavailable"});
function reconcile(component){
 for(let i=0;i<RECONCILE_STEPS;i++){
  const step=component.reconcileStep();
  if(step.kind!=="reconciling")return step.kind==="reconciled";
 }
 return false;
}

export class CircleExecution{
 #storage;#clock;#scope;#store=null;
 /** scope: {circleID,formationID,offer}, supplied by the namespace. */
 constructor(storage,clock,scope){this.#storage=storage;this.#clock=clock;this.#scope=scope;}
 #current(){
  if(!this.#store||this.#store.revoked)this.#store=new DeliveryStore(this.#storage,this.#clock,this.#scope);
  return this.#store;
 }
 /** Returns the Response to a request addressed to this committed Circle. */
 async handle(envelope){
  const store=this.#current();
  try{await store.openExisting();}catch{return unavailable();}
  return reconcile(store)?store.handleExistingRequest(rawFromOwnedEnvelope(envelope)):unavailable();
 }
 /** Private reservation delivery from the namespace. */
 commitReserved(envelope){return this.#current().commitReservedFirstProvision(envelope);}
 /** Scheduled cleanup; see DeliveryStore.cleanup. */
 async cleanup(){
  const store=this.#current();
  try{await store.openExisting();}catch{return denied;}
  return store.cleanup();
 }
 /** Private maintenance from the namespace. */
 retire(){return this.#current().retireCommittedCircle();}
}

export class NamespaceExecution{
 #storage;#clock;#offer;#deliver;#retire;#admission;#namespace=null;
 /** deliver(target,envelope) and retire(target) reach the Circle's execution. */
 constructor(storage,clock,offer,{deliver,retire,admission=null}){
  this.#storage=storage;this.#clock=clock;this.#offer=offer;this.#deliver=deliver;this.#retire=retire;this.#admission=admission;
 }
 /** Operator-only creation of a fresh origin; no request path calls it. */
 genesis(){return initializeFreshNamespace(this.#storage,this.#offer,this.#clock,{admission:this.#admission!==null});}
 #current(){
  if(!this.#namespace||this.#namespace.revoked){
   this.#namespace=new NamespaceAdmission(this.#storage,this.#offer,this.#clock,this.#deliver,this.#retire,generateCircleID,{admission:this.#admission});
  }
  return this.#namespace.openExisting().kind==="namespace-open"&&reconcile(this.#namespace)?this.#namespace:null;
 }
 resolve(route){
  const n=this.#current();
  if(!n)return denied;
  return route.formationID!==undefined?n.lookupFormation(route.formationID):n.lookupCircle(route.circleID);
 }
 async provision(envelope){
  const n=this.#current();
  return n?n.provision(rawFromOwnedEnvelope(envelope)):denied;
 }
 async retire(circleID){
  const n=this.#current();
  return n?n.retire(circleID):denied;
 }
}
