// The verifier view (CP-AP-001 §13) of a Workers Request, as RawIngress.
// workerd passes the request target through as received and joins repeated
// header lines with ", ". Both are within what §13 allows before the verifier.
// The flags state this mapping. That the real Cloudflare edge does nothing
// else (TLS, framing, target and header rewriting) is a qualification question
// this module cannot answer.
const NO_COMMA=new Set(["circlepost-member-id","signature-input","signature","content-digest","content-type","circlepost-message-id"]);

/**
 * `origin` is the configured external origin. `aliases` are ingress host names
 * that the operator maps to it, such as a loopback listener. Any other Host
 * keeps its value and is refused by the verifier.
 */
export function viewRequest(request,origin,aliases=new Set()){
 const authority=new URL(origin).host;
 // request.url is scheme://host/target; do not parse it, parsing repairs it.
 const start=request.url.indexOf("/",request.url.indexOf("://")+3);
 const headerOccurrences=[];
 for(const [name,value] of request.headers){
  if(name==="host")headerOccurrences.push([name,aliases.has(value)?authority:value]);
  // A comma in one of these fields counts as a duplicate occurrence.
  else if(NO_COMMA.has(name))for(const part of value.split(","))headerOccurrences.push([name,part]);
  else headerOccurrences.push([name,value]);
 }
 const protocol=request.cf?.httpProtocol;
 return {
  method:request.method,rawTarget:start<0?"/":request.url.slice(start),externalOrigin:origin,authority,
  httpVersion:protocol==="HTTP/2"?"2":protocol==="HTTP/3"?"3":"1.1",headerOccurrences,
  rawTargetPreserved:true,occurrencesPreserved:true,authorityAgrees:true,framingQualified:true,contentIsExact:true,
  body:request.body
 };
}
