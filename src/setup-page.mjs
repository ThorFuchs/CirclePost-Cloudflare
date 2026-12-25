// The operator's page at /setup, outside the CirclePost surface. Every action needs
// the operator key, a secret of the Worker, in the body of a POST request. With
// "Accept: application/json" the same actions answer in JSON.
const MIN_KEY=32,MAX_FORM=4096;
const encoder=new TextEncoder();
const HEADERS={"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff",
 "Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"};
const escape=s=>String(s).replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");

const page=(status,...parts)=>new Response(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>CirclePost setup</title>
<style>
:root{color-scheme:light dark}
body{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem}
label{display:block;margin:1rem 0 .25rem}
input{font:inherit;width:100%;box-sizing:border-box;padding:.5rem}
button{font:inherit;padding:.5rem 1rem;margin:1rem .5rem 0 0}
code{overflow-wrap:anywhere;font-size:1.05em}
.note{border-left:.25rem solid #9E1B5B;padding-left:1rem}
td,th{text-align:left;padding:.25rem 1rem .25rem 0}
</style></head><body>
<h1>CirclePost on Cloudflare</h1>
${parts.join("\n")}
</body></html>
`,{status,headers:{...HEADERS,"Content-Type":"text/html; charset=utf-8"}});
const keyField='<label for="key">Operator key</label><input id="key" name="key" type="password" autocomplete="off" required>';
const form=content=>'<form method="post" action="/setup">'+keyField+content+"</form>";
const button=(action,text)=>`<button name="action" value="${action}">${text}</button>`;
const setUpForm=origin=>`<p>This service is not set up yet. It will keep the address you set it up at:</p>
<p><code>${escape(origin)}</code></p>
<p>If you want to use your own domain, connect it first and open this page there. The address can't be changed later.</p>
${form(button("setup","Set up"))}`;
const manageForm=form(button("show","Show access codes")+button("add","New access code")+
 '<label for="code">Access code or its ID</label><input id="code" name="code" autocomplete="off">'+button("block","Block this code"));

function same(a,b){let d=a.length^b.length;for(let i=0;i<a.length;i++)d|=a[i]^b[i%b.length];return d===0;}
const digest=async s=>new Uint8Array(await crypto.subtle.digest("SHA-256",encoder.encode(s)));

async function readForm(request){
 if((request.headers.get("content-type")??"").split(";")[0].trim()!=="application/x-www-form-urlencoded")return null;
 let size=0;const chunks=[];
 for await(const c of request.body??[]){size+=c.byteLength;if(size>MAX_FORM)return null;chunks.push(c);}
 return new URLSearchParams(await new Blob(chunks).text());
}

/** `operator` is the object in src/worker.mjs. */
export async function setupPage(request,env,operator){
 const origin=new URL(request.url).origin,json=request.headers.get("accept")==="application/json";
 const answer=(status,data,...parts)=>json?new Response(JSON.stringify(data)+"\n",{status,headers:{...HEADERS,"Content-Type":"application/json"}}):page(status,...parts);
 const refuse=(status,text)=>answer(status,{error:text},`<p class="note">${escape(text)}</p>`,'<p><a href="/setup">Back</a></p>');
 try{
  if(typeof env.OPERATOR_KEY!=="string"||env.OPERATOR_KEY.length<MIN_KEY)
   return refuse(503,"The Worker needs a secret with the name OPERATOR_KEY and at least "+MIN_KEY+" characters. Add it to the Worker's settings, then open this page again.");
  const ready=await operator.isReady(env);
  if(request.method==="GET")return answer(200,{ready},ready?"<p>This service is set up.</p>"+manageForm:setUpForm(origin));
  if(request.method!=="POST")return refuse(405,"Use GET or POST.");
  const fields=await readForm(request);
  if(!fields)return refuse(400,"This is not the form of this page.");
  if(!same(await digest(fields.get("key")??""),await digest(env.OPERATOR_KEY)))return refuse(403,"The operator key is wrong.");
  const action=fields.get("action"),once=code=>`<p>Access code:</p><p class="note"><code>${escape(code)}</code></p>
<p>Copy it now, because it is not shown again. An app needs it to create a Circle. Joining one needs no code.</p>`;
  if(action==="setup"){
   if(ready)return refuse(409,"This service is already set up.");
   if(!origin.startsWith("https://"))return refuse(400,"Open this page over https.");
   const {origin:pinned,code,elsewhere}=await operator.setUp(env,origin);
   if(elsewhere)return refuse(409,"The setup was started at "+pinned+". Finish it there.");
   return answer(200,{origin:pinned,accessCode:code},`<p>Done. Apps reach the service at this address:</p><p class="note"><code>${escape(pinned)}</code></p>`,
    code?once(code):"<p>Anybody who knows the address can create a Circle.</p>",'<p><a href="/setup">Continue</a></p>');
  }
  if(!ready)return refuse(409,"This service is not set up yet.");
  if(action==="show"){
   const state=await operator.state(env);
   return answer(200,state,`<p>Address: <code>${escape(state.origin)}</code></p>`,state.admission
    ?"<table><tr><th>ID</th><th>Created</th><th></th></tr>"+state.codes.map(c=>`<tr><td><code>${escape(c.id)}</code></td><td>${new Date(c.createdAt*1000).toISOString().slice(0,10)}</td><td>${c.revoked?"blocked":"valid"}</td></tr>`).join("")+"</table>"
    :"<p>Anybody who knows the address can create a Circle.</p>",'<p><a href="/setup">Back</a></p>');
  }
  if(!(await operator.state(env)).admission)return refuse(409,"This service was set up without access codes.");
  if(action==="add"){const code=await operator.addCode(env);return answer(200,{accessCode:code},once(code),'<p><a href="/setup">Back</a></p>');}
  if(action==="block"){
   if(!await operator.revokeCode(env,(fields.get("code")??"").trim()))return refuse(404,"There is no such access code.");
   return answer(200,{blocked:true},"<p>The code is blocked. Circles that exist continue to work, and tokens that an app already has stay valid until it uses them.</p>",'<p><a href="/setup">Back</a></p>');
  }
  return refuse(400,"This is not the form of this page.");
 }catch{return refuse(500,"That did not work. Try again.");}
}
