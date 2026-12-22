// Runs the unchanged components for boundaries-selftest.mjs, inside the runtime
// under test. TEST ENTRY ONLY: it sets the clock to any second and writes
// stored values directly, because no client can reach sequence 2^64-2 or the
// year 9999. No server, Worker or Durable Object of the service imports it.
import {DeliveryStore} from "../src/delivery-store.mjs";
import {rawFromOwnedEnvelope} from "../src/first-provision.mjs";
import {canonicalProvisionShape} from "../src/formation-descriptor.mjs";
import {strictJSON} from "../src/strict-json.mjs";

const bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));

export class BoundaryHost {
 #openStorage;#storage=null;#store=null;#scope=null;#now=0;
 /** `openStorage()` resolves to an empty Durable Object SQLite storage. */
 constructor(openStorage){this.#openStorage=openStorage;}
 #newStore(){return new DeliveryStore(this.#storage,()=>({now:this.#now,trustworthy:true,executionQualified:true}),this.#scope);}
 #envelope({method,target,headers,body}){
  const origin=this.#scope.offer.origin;
  return {method,rawTarget:target,externalOrigin:origin,rawTargetPreserved:true,occurrencesPreserved:true,authorityAgrees:true,framingQualified:true,
   contentIsExact:true,httpVersion:"1.1",authority:new URL(origin).host,headerOccurrences:headers,bodyBytes:bytes(body)};
 }
 async run({op,...a}){
  if(a.now!==undefined)this.#now=a.now;
  switch(op){
   case "json":try{return {value:strictJSON(new TextEncoder().encode(a.text))};}catch{return {refused:true};}
   case "provision-shape":return {valid:canonicalProvisionShape(new TextEncoder().encode(a.text))};
   // An empty reserved Circle.
   case "reserve":this.#storage=await this.#openStorage();this.#scope=a.scope;this.#store=null;return {};
   case "provision":return this.#newStore().commitReservedFirstProvision(this.#envelope(a.request));
   // A new execution over the stored values, as after a restart.
   case "open":
    this.#store=this.#newStore();
    try{await this.#store.openExisting();return {opened:true};}catch{return {opened:false};}
   case "request":{
    const r=await this.#store.handleExistingRequest(rawFromOwnedEnvelope(this.#envelope(a.request)));
    return {status:r.status,body:await r.json()};
   }
   case "retire":return this.#newStore().retireCommittedCircle();
   case "sql":
    try{return {rows:this.#storage.transactionSync(()=>a.statements.map(([q,...args])=>this.#storage.sql.exec(q,...args).toArray()))};}
    catch(error){return {error:String(error.message)};}
  }
  throw Error("unknown operation "+op);
 }
}
