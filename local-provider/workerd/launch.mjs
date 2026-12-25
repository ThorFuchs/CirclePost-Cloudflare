// Serves the Durable Object host (src/delivery-objects.mjs) from workerd,
// Cloudflare's open-source Workers runtime, on the loopback interface. LOCAL
// TEST HARNESS ONLY: no Cloudflare account, no network edge, no deployment.
// The state directory holds one SQLite file per object, written by workerd.
import {spawn} from "node:child_process";
import {connect,createServer} from "node:net";
import {createInterface} from "node:readline";
import {existsSync,mkdirSync,writeFileSync} from "node:fs";
import {join,resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {build} from "esbuild";
import workerd from "workerd";

export const COMPATIBILITY_DATE="2026-11-30"; // as in wrangler.toml
const START_MS=20000;
const text=v=>JSON.stringify(v); // Cap'n Proto text literals take JSON escapes

/**
 * A byte-for-byte TCP relay in front of workerd. It keeps client connections
 * open while the process behind it is replaced, as an edge does when a Durable
 * Object restarts, and it does not interpret HTTP.
 */
async function startRelay(port){
 const links=new Set();let target=0;
 const server=createServer(client=>{
  const link={upstream:null};links.add(link);
  client.on("data",data=>{
   if(!link.upstream){
    const upstream=link.upstream=connect(target,"127.0.0.1");
    upstream.on("data",d=>client.write(d));
    upstream.on("error",()=>{});
    // workerd ended the connection itself: pass that on.
    upstream.on("close",()=>{if(link.upstream===upstream)client.end();});
   }
   link.upstream.write(data);
  });
  client.on("error",()=>{});
  client.on("close",()=>{links.delete(link);link.upstream?.destroy();});
 });
 await new Promise((done,fail)=>{server.once("error",fail);server.listen(port,"127.0.0.1",done);});
 return {port:server.address().port,
  /** Callers quiesce first; the next bytes of a client open a new upstream. */
  detach(){for(const link of links){const u=link.upstream;link.upstream=null;u?.destroy();}},
  attach(p){target=p;},
  close(){server.close();for(const link of links)link.upstream?.destroy();}};
}

/** Starts workerd with a configuration of one socket; `port` resolves once it listens. */
export function serve(config,onLine){
 const p=spawn(workerd.default??workerd,["serve",config,"--control-fd=3"],{stdio:["ignore","pipe","inherit","pipe"]});
 createInterface({input:p.stdout}).on("line",onLine);
 const port=new Promise((done,fail)=>{
  const timer=setTimeout(()=>{p.kill("SIGKILL");fail(Error("workerd did not listen in time"));},START_MS);
  const settle=(f,v)=>{clearTimeout(timer);f(v);};
  p.once("error",e=>settle(fail,e));
  p.once("exit",status=>settle(fail,Error("workerd stopped with status "+status)));
  createInterface({input:p.stdio[3]}).on("line",line=>{
   const event=JSON.parse(line);
   if(event.event==="listen")settle(done,event.port);
  });
 });
 return {process:p,port};
}

/**
 * `cleanupSeconds` shortens the time between two cleanups of a Circle.
 * `offset()` is the test clock offset; workerd reads it when it starts. The
 * result has the port, `restart()` (a new process over the same files) and
 * `close()`.
 */
export async function startWorkerd({origin,dir,offer,capabilities,admission=null,cleanupSeconds,port=0,offset=()=>0,log=()=>{}}){
 dir=resolve(dir);
 const state=join(dir,"objects"),bundle=join(dir,"worker.js"),marker=join(dir,"namespace-created");
 mkdirSync(state,{recursive:true});
 await build({entryPoints:[fileURLToPath(new URL("./worker.mjs",import.meta.url))],outfile:bundle,
  bundle:true,format:"esm",target:"es2022",external:["cloudflare:workers"],logLevel:"error"});
 const relay=await startRelay(port),listening=relay.port;
 const aliases=["127.0.0.1:"+listening,"localhost:"+listening];
 let child=null;

 async function start(operator){
  const settings={origin,offer,capabilities,admission,aliases,cleanupSeconds,clockOffset:offset()};
  const config=join(dir,"workerd.capnp");
  // Readable by the owner only: with admission it holds the issuer's keys.
  writeFileSync(config,`@0xd2f1a7c35be84960;
using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "delivery", worker = .delivery),
    (name = "objects", disk = (path = ${text(state)}, writable = true)),
  ],
  sockets = [
    ${operator?'(name = "operator", address = "127.0.0.1:0", http = (), service = (name = "delivery", entrypoint = "operator")),':
     '(name = "http", address = "127.0.0.1:0", http = (), service = "delivery"),'}
  ],
);
const delivery :Workerd.Worker = (
  modules = [(name = "worker.js", esModule = embed "worker.js")],
  compatibilityDate = "${COMPATIBILITY_DATE}",
  durableObjectNamespaces = [
    (className = "NamespaceObject", uniqueKey = "namespace", enableSql = true),
    (className = "CircleObject", uniqueKey = "circles", enableSql = true),
    (className = "AdmissionObject", uniqueKey = "admission", enableSql = true),
  ],
  durableObjectStorage = (localDisk = "objects"),
  bindings = [
    (name = "NAMESPACE", durableObjectNamespace = "NamespaceObject"),
    (name = "CIRCLES", durableObjectNamespace = "CircleObject"),
    (name = "ADMISSION", durableObjectNamespace = "AdmissionObject"),
    (name = "SETTINGS", json = ${text(JSON.stringify(settings))}),
  ],
);
`,{mode:0o600});
  const started=serve(config,line=>{
   let entry=null;try{entry=JSON.parse(line);}catch{}
   if(entry?.kind==="request"){const {kind,...rest}=entry;log(rest);}else console.error(line);
  });
  child=started.process;
  return started.port;
 }
 function stop(){
  const p=child;child=null;
  if(!p||p.exitCode!==null||p.signalCode!==null)return Promise.resolve();
  return new Promise(done=>{p.once("exit",done);p.kill("SIGTERM");});
 }

 // Genesis is an operator action on a fresh origin: once, before the public
 // socket exists. Without the marker, leftover state makes it fail.
 if(!existsSync(marker)){
  const operatorPort=await start(true);
  try{
   const r=await fetch("http://127.0.0.1:"+operatorPort+"/",{method:"POST"});
   if(r.status!==204)throw Error("namespace genesis failed");
  }finally{await stop();}
  writeFileSync(marker,origin+"\n");
 }
 relay.attach(await start(false));
 return {port:listening,
  async close(){relay.close();await stop();},
  async restart(){relay.detach();await stop();relay.attach(await start(false));}};
}
