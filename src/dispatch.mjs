// Request dispatch shared by every host of the Delivery Service components:
// the Node harness and the Durable Objects (src/delivery-objects.mjs). It
// holds the order of CP-AP-001 §15 step 1: bounds, routing, media, framing and
// proof syntax are decided before any namespace or Circle lookup, so an answer
// to an unsigned request never depends on whether a Circle exists.
import {ISSUANCE_TARGET} from "./client-admission.mjs";
import {classifyRawTarget,preflightRawRequest} from "./http-auth.mjs";

const TITLES={401:"Authentication failed.",404:"Resource not found.",503:"Provider unavailable."};
export function problem({status,code,retryAfter}){
 const headers={"Cache-Control":"no-store","Content-Type":"application/problem+json"};
 if(status===401)headers["WWW-Authenticate"]='CirclePost-Signature realm="circlepost-v1"';
 if((status===429||status===503)&&Number.isSafeInteger(retryAfter))headers["Retry-After"]=String(retryAfter);
 const title=code==="circlepost.authentication_required"?"Authentication required.":TITLES[status]??"Request denied.";
 return new Response(JSON.stringify({type:"about:blank",title,status,code}),{status,headers});
}
export const unavailable=()=>problem({status:503,code:"circlepost.delivery_service_unavailable"});
export function json(status,body){
 return new Response(JSON.stringify(body),{status,headers:{"Cache-Control":"no-store","Content-Type":"application/json"}});
}
function provisioned(r){
 const {circleID,state,rosterCommitment,rosterSize,confirmationsReceived,formationID,expiresAt,formationOutcome}=r;
 return json(201,{circleID,state,rosterCommitment,rosterSize,confirmationsReceived,formationID,expiresAt,formationOutcome});
}

/**
 * Answers one RawIngress (src/http-auth.d.mts).
 * `discovery` is the capabilities document of `origin`.
 * `namespace.resolve(route)` returns a namespace lookup or a denial;
 * `namespace.provision(envelope)` the first-provision result.
 * `circle({circleID,formationID},envelope)` returns the Circle's Response.
 * `issue(raw)` answers the CP-CA-001 issuance route; without it the route is
 * unassigned.
 * An envelope holds the raw facts plus the owned `bodyBytes`, and can be
 * passed between Durable Objects.
 */
export async function dispatch(raw,{origin,discovery,namespace,circle,issue=null}){
 try{
  if(issue&&raw.method==="POST"&&raw.rawTarget===ISSUANCE_TARGET){
   const result=await issue(raw);
   return result.kind==="issued"?json(200,result.body):problem(result);
  }
  const classified=classifyRawTarget(raw.method,raw.rawTarget);
  if(classified.kind!=="route")return problem(classified);
  // No Push is advertised, so its routes are not resolved.
  if(classified.route.kind.startsWith("push-"))return problem({status:404,code:"circlepost.resource_not_found"});
  const checked=await preflightRawRequest(raw,origin);
  if(checked.kind!=="preflight")return problem(checked);
  const route=checked.route;
  if(route.kind==="discovery")return json(200,discovery);

  const {body,...facts}=raw,envelope=Object.freeze({...facts,bodyBytes:checked.body});
  const found=await namespace.resolve(route);
  if(found.kind==="denied")return problem(found);
  if(found.phase==="committed")return await circle({circleID:found.circleID,formationID:found.formationID},envelope);
  if(found.phase!=="absent")return unavailable();
  // Without a current record no key can be resolved, except the submitted
  // creator key of a first provision.
  if(route.kind!=="provision")return problem({status:401,code:"circlepost.authentication_failed"});
  const result=await namespace.provision(envelope);
  return result.kind==="provisioned"?provisioned(result):problem(result);
 }catch{return unavailable();}
}
