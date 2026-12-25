// Runs the deployable Worker, src/worker.mjs with the bindings of wrangler.toml, in
// workerd over HTTPS on the loopback interface. LOCAL TEST ONLY: no Cloudflare
// account, no network edge, no deployment. `address` is https://localhost:PORT;
// other names of the certificate reach the same Worker.
import {execFileSync} from "node:child_process";
import {existsSync,mkdirSync,readFileSync,writeFileSync} from "node:fs";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {build} from "esbuild";
import {serve} from "./launch.mjs";

const text=v=>JSON.stringify(v);
/** The parts of wrangler.toml that this run needs, so that both can't differ. */
export function readConfiguration(){
 const toml=readFileSync(new URL("../../wrangler.toml",import.meta.url),"utf8").replace(/^#.*$/gm,"");
 const one=name=>new RegExp("^"+name+' = "([^"]*)"',"m").exec(toml)[1];
 const objects=[...toml.matchAll(/name = "([A-Z]+)"\s+class_name = "(\w+)"/g)].map(([,binding,className])=>({binding,className}));
 const migrated=[...toml.matchAll(/new_sqlite_classes = \[([^\]]*)\]/g)].flatMap(([,list])=>list.match(/\w+/g));
 if(JSON.stringify(migrated)!==JSON.stringify(objects.map(o=>o.className)))throw Error("wrangler.toml: every bound class needs its migration");
 return {main:one("main"),compatibilityDate:one("compatibility_date"),objects,vars:{CLIENT_ADMISSION:one("CLIENT_ADMISSION")}};
}

export async function startDeployable({dir,port=0,vars={},entry,extraObjects=[],onLine=line=>console.error(line)}){
 const c=readConfiguration(),state=join(dir,"objects"),bundle=join(dir,"worker.js"),cert=join(dir,"cert.pem"),key=join(dir,"key.pem");
 mkdirSync(state,{recursive:true});
 if(!existsSync(cert))execFileSync("openssl",["req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes","-days","2",
  "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,IP:127.0.0.1","-addext","basicConstraints=critical,CA:FALSE","-keyout",key,"-out",cert],{stdio:"ignore"});
 await build({entryPoints:[entry??fileURLToPath(new URL("../../"+c.main,import.meta.url))],outfile:bundle,
  bundle:true,format:"esm",target:"es2022",external:["cloudflare:workers"],logLevel:"error"});
 const objects=[...c.objects,...extraObjects],config=join(dir,"workerd.capnp");
 writeFileSync(config,`@0xd2f1a7c35be84961;
using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "worker", worker = .worker),
    (name = "objects", disk = (path = ${text(state)}, writable = true)),
  ],
  sockets = [(name = "https", address = "127.0.0.1:${port}", service = "worker", https = (options = (), tlsOptions = (
    keypair = (privateKey = embed "key.pem", certificateChain = embed "cert.pem"))))],
);
const worker :Workerd.Worker = (
  modules = [(name = "worker.js", esModule = embed "worker.js")],
  compatibilityDate = ${text(c.compatibilityDate)},
  durableObjectNamespaces = [${objects.map(o=>`(className = "${o.className}", uniqueKey = "${o.binding}", enableSql = true)`).join(", ")}],
  durableObjectStorage = (localDisk = "objects"),
  bindings = [
    ${[...objects.map(o=>`(name = "${o.binding}", durableObjectNamespace = "${o.className}")`),
      ...Object.entries({...c.vars,...vars}).map(([name,value])=>`(name = "${name}", text = ${text(value)})`)].join(",\n    ")}
  ],
);
`,{mode:0o600});
 const started=serve(config,onLine),actual=await started.port;
 return {address:"https://localhost:"+actual,port:actual,ca:readFileSync(cert),
  stop:()=>new Promise(done=>{started.process.once("exit",done);started.process.kill("SIGTERM");})};
}
