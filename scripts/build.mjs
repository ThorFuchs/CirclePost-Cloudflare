// Local build only. Do not add a remote-deployment mode to this wrapper.
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {copyFileSync,existsSync,mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {dirname,join} from "node:path";
import {fileURLToPath} from "node:url";
import {verify} from "./verify.mjs";
const root=dirname(dirname(fileURLToPath(import.meta.url)));
assert.equal(process.argv.length,2,"no build arguments supported");
assert.equal(process.versions.node,"22.16.0");
verify(root);
assert.equal(JSON.parse(readFileSync(join(root,"node_modules/wrangler/package.json"),"utf8")).version,"4.171.0");
const target=join(root,"dist");assert(!existsSync(target),"dist already exists");
const temp=mkdtempSync(join(tmpdir(),"circlecloudflare-build-"));
try {
 const work=join(temp,"project"),home=join(temp,"home"),out=join(temp,"bundle"),meta=join(temp,"metafile.json");
 mkdirSync(join(work,"src"),{recursive:true});mkdirSync(home);mkdirSync(out);
 for(const p of ["wrangler.toml","package.json","tsconfig.json","src/index.ts","src/circle-object.ts","src/cloudflare-types.d.ts"])copyFileSync(join(root,p),join(work,p));
 // Only checked inputs; no .env/.dev.vars, user HOME, credential, or extra project files.
 const cli=join(root,"node_modules","wrangler","bin","wrangler.js");
 const r=spawnSync(process.execPath,[cli,"deploy","--dry-run","--config",join(work,"wrangler.toml"),"--outdir",out,"--metafile",meta],{
  cwd:work,env:{PATH:process.env.PATH??"",HOME:home,XDG_CONFIG_HOME:home,XDG_CACHE_HOME:home,CI:"true",WRANGLER_SEND_METRICS:"false"},encoding:"utf8",timeout:120000,maxBuffer:2*1024*1024
 });
 assert.equal(r.status,0,"Wrangler dry run failed: "+(r.error?.code??"nonzero exit"));
 assert(!/unexpected fields|unknown (field|property)|unrecognized (field|property)/i.test(r.stderr+r.stdout),"configuration schema warning");
 const graph=JSON.parse(readFileSync(meta,"utf8"));
 const inputs=Object.keys(graph.inputs).map(p=>p.replace(/\\/g,"/").replace(/^\.\//,"")).sort();
 assert.deepEqual(inputs,["src/circle-object.ts","src/index.ts"],"unexpected runtime import graph");
 const bundle=readFileSync(join(out,"index.js"));
 assert(bundle.length>0&&bundle.length<1000000,"unexpected bundle size");
 mkdirSync(target,{mode:0o700});
 writeFileSync(join(target,"index.js"),bundle,{flag:"wx",mode:0o600});
 writeFileSync(join(target,"build-evidence.json"),JSON.stringify({kind:"CIRCLECLOUDFLARE_LOCAL_DRY_RUN_ONLY",wrangler:"4.171.0",inputs,bundleSHA256:createHash("sha256").update(bundle).digest("hex"),externalExecutionAuthorized:false},null,2)+"\n",{flag:"wx",mode:0o600});
 console.log(readFileSync(join(target,"build-evidence.json"),"utf8"));
}finally{rmSync(temp,{recursive:true,force:true});}
