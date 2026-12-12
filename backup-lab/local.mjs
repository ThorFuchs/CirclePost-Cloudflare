import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync,copyFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {CircleLab} from './store.mjs';
import {runSuite} from './suite.mjs';
const dir=mkdtempSync(join(tmpdir(),'circlepost-w02-'));let dbs=new Map();
function close(){for(const db of dbs.values())db.close();dbs.clear();}
const fileFor=scope=>join(dir,Buffer.from(scope).toString('hex')+'.sqlite');
const driver={
 async call({op,a,name,p,origin}){
  const scope=origin+'|'+name;
  if(!dbs.has(scope)){const file=fileFor(scope);const db=new DatabaseSync(file);db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');dbs.set(scope,db);}
  const db=dbs.get(scope);const storage={sql:{exec(sql,...args){args=args.map(x=>x instanceof ArrayBuffer?new Uint8Array(x):x);const stmt=db.prepare(sql);return {toArray:()=>/^\s*SELECT/i.test(sql)?stmt.all(...args):(stmt.run(...args),[])};}},transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}};
  const lab=new CircleLab(storage,origin,name,p);lab.schema();return lab.run(op,a);
 },async restart(){close();}
};
try{
 const passed=await runSuite(driver);
 // Entire-domain rollback demonstrator, deliberately a synthetic disposable copy.
 // This is an observed limitation, not a successful anti-rollback guarantee.
 const origin='https://rollback-lab.invalid', name='rollback', p={r:172800,bytes:16,rows:2}, now=1800000000;
 let n=0;const cmd=(op,a={})=>driver.call({op,origin,name,p,a:{now,proof:{member:'A',key:'A-key',nonce:'r'+(++n),expires:now+300},...a}});
 if((await cmd('provision')).status!==201)throw Error('rollback lab provision');
 await driver.restart(); const file=fileFor(origin+'|'+name), backup=join(dir,'disposable-old.sqlite');copyFileSync(file,backup);
 if((await cmd('rotate',{newKey:'A-new'})).status!==200)throw Error('rotation');
 if((await cmd('head')).status!==401)throw Error('old key should be denied');
 await driver.restart();copyFileSync(backup,file);
 const flagged=(await cmd('head',{incident:true})).status===503;
 const silent=(await cmd('head')).status===200;
 if(!flagged||!silent)throw Error('unexpected rollback boundary result');
 console.log('OBSERVED LIMIT: flagged historical image blocked; silent whole-domain rollback revives synthetic old key (excluded fault, NOT a security pass)');
 console.log(JSON.stringify({kind:'LOCAL_SQLITE_DESIGN_SMOKE',node:process.version,tests:passed.length,passed,rollbackBoundary:{flaggedBlocked:flagged,silentRollbackRevivesOldKey:silent,qualification:'OBSERVED_LIMIT_NOT_SECURITY_PASS'},actualConformance:'NOT_RUN',cloudflareProduction:'NOT_RUN'}));
}finally{close();rmSync(dir,{recursive:true,force:true});}
