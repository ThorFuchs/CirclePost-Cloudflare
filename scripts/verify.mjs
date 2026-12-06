import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {lstatSync,readFileSync,readdirSync} from "node:fs";
import {join,dirname,resolve} from "node:path";
import {fileURLToPath} from "node:url";
const ROOT=dirname(dirname(fileURLToPath(import.meta.url)));
const PAYLOAD=[".gitignore",".node-version","LICENSE","README.md","package-lock.json","package.json","scripts/build.mjs","scripts/verify.mjs","src/circle-object.ts","src/cloudflare-types.d.ts","src/index.ts","tests/bootstrap.test.mjs","tsconfig.json","wrangler.toml"].sort();
const hash=b=>createHash("sha256").update(b).digest("hex");
function file(root,p){
 const parts=p.split("/");let path=root;
 for(let i=0;i<parts.length;i++){
  path=join(path,parts[i]);const st=lstatSync(path);
  assert(i===parts.length-1?st.isFile():st.isDirectory(),"not a regular export path: "+p);
 }
 return readFileSync(path);
}
export function verify(root=ROOT,{strict=false}={}){
 root=resolve(root);assert(lstatSync(root).isDirectory());
 const manifestBytes=file(root,"release-manifest.json"),m=JSON.parse(manifestBytes);
 assert.equal(m.kind,"CIRCLECLOUDFLARE_BOOTSTRAP_NOT_DEPLOYMENT_AUTHORIZATION");
 assert.equal(m.version,"0.0.0-scaffold.1");
 assert.equal(m.externalExecutionAuthorized,false);assert.equal(m.conformance,"NOT_RUN");
 assert.deepEqual(m.files.map(x=>x.path),PAYLOAD);
 const lines=[];
 for(const x of m.files){
  const b=file(root,x.path);
  assert.equal(b.length,x.bytes,"size mismatch: "+x.path);
  assert.equal(hash(b),x.sha256,"hash mismatch: "+x.path);
  lines.push([x.path,x.sha256]);
 }
 lines.push(["release-manifest.json",hash(manifestBytes)]);
 const expected=lines.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0).map(([p,h])=>h+"  "+p+"\n").join("");
 assert.equal(file(root,"SHA256SUMS").toString("utf8"),expected,"inventory mismatch");
 if(strict){
  const actual=[];
  function walk(rel){
   for(const name of readdirSync(join(root,rel))){
    if(!rel&&name===".git")continue;
    const p=rel?rel+"/"+name:name,st=lstatSync(join(root,p));
    if(st.isDirectory())walk(p);else{assert(st.isFile(),"unexpected non-regular path");actual.push(p);}
   }
  }
  walk("");assert.deepEqual(actual.sort(),[...PAYLOAD,"release-manifest.json","SHA256SUMS"].sort(),"unexpected export paths");
 }
 return {status:"PASS",files:PAYLOAD.length+2,sourceCommit:m.sourceCommit,manifestSHA256:hash(manifestBytes),externalExecutionAuthorized:false};
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 assert(process.argv.length===2||(process.argv.length===3&&process.argv[2]==="--strict"));
 console.log(JSON.stringify(verify(ROOT,{strict:process.argv[2]==="--strict"})));
}
