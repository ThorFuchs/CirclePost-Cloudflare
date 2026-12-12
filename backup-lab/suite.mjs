// Common synthetic behavioral witnesses, for real local SQLite and optional workerd.
import {offer} from './store.mjs';
const DAY=86400,T=1800000000, small=offer(2*DAY,16,2), large=offer(30*DAY,1_000_000_000,200_000);
export async function runSuite(driver){
  let nonce=0,passed=[];
  const proof=(now,member='A',key=member+'-key')=>({member,key,nonce:'n'+(++nonce),expires:now+300});
  const check=(name,b)=>{if(!b)throw Error('FAIL '+name);passed.push(name);console.log('PASS '+name);};
  const call=(op,a={},name='first',p=small,origin='https://old.invalid')=>driver.call({op,a,name,p,origin});
  const c=(op,now,a={},name='first',p=small,origin='https://old.invalid')=>call(op,{now,proof:proof(now),...a},name,p,origin);
  const rec=(now,tag,at,size=8,fill=7,issued=now)=>({id:`${issued}:${tag}`,tag,issued,at,size,fill});
  check('absent state cannot implicitly provision',(await c('head',T)).status===503);
  check('explicit synthetic provision',(await c('provision',T)).status===201);
  const r=rec(T,'one',0,8,7,T+60);
  const first=await c('append',T,r);check('conditional append persists once',first.status===201&&first.seq===1);
  // Discard the first result as though its response were lost; restart runtime.
  await driver.restart();
  const retry=await c('append',T+1,r);check('lost response exact retry after restart',retry.status===200&&retry.seq===1&&retry.stored===T);
  check('same ID different bytes rejected',(await c('append',T+1,{...r,fill:8})).status===409);
  check('same ID different predecessor rejected',(await c('append',T+1,{...r,at:1})).status===409);
  const abortProof=proof(T+1), second=rec(T+1,'two',1);
  check('transaction abort injects 503',(await c('append',T+1,{...second,proof:abortProof,abortBeforeCommit:true})).status===503);
  check('aborted append leaves head and quota unchanged',(await c('head',T+1)).bytes===8);
  check('admitted proof remains spent after rollback',(await c('append',T+1,{...second,proof:abortProof})).reason==='replay');
  check('same prepared bytes fresh proof can commit',(await c('append',T+1,second)).status===201);
  check('capacity denial no early eviction',(await c('append',T+1,rec(T+1,'three',2))).status===429&&(await c('head',T+1)).bytes===16);
  check('stale predecessor rejected',(await c('append',T+1,rec(T+1,'stale',1))).reason==='predecessor');
  check('other member pulls contiguous suffix',(await c('fetch',T+1,{after:0,proof:proof(T+1,'B')})).rows.map(x=>x.seq).join(',')==='1,2');
  check('policy mismatch fail closed',(await c('head',T+1,{},'first',offer(7*DAY,16,2))).status===503);
  check('known incident blocks read',(await c('head',T+1,{incident:true})).status===503);
  check('known incident blocks append',(await c('append',T+1,{...rec(T+1,'incident',2),incident:true})).status===503);
  check('clock regression fails closed',(await c('head',T)).status===503);
  check('expiry minus one retained',(await c('head',T+small.r-1)).n===2);
  const h=await c('head',T+small.r);check('exact expiry advances floor atomically',h.head===2&&h.floor===2&&h.n===1&&h.bytes===8);
  check('old cursor explicit gap',(await c('fetch',T+small.r,{after:0})).reason==='cursor_expired');
  check('purged future-skew ID cannot be readmitted',(await c('append',T+small.r,r)).reason==='id_expired');
  check('freed capacity available without deleting live record',(await c('append',T+small.r,rec(T+small.r,'fresh',2))).status===201);
  const now=T+small.r;
  check('synthetic key replacement commits',(await c('rotate',now,{newKey:'A-new'})).status===200);
  await driver.restart();
  check('old authorization denied after restart',(await c('head',now)).status===401);
  check('close persists',(await c('close',now,{proof:proof(now,'A','A-new')})).status===200);
  await driver.restart();
  check('closed circle cannot append after restart',(await c('append',now,{...rec(now,'closed',3),proof:proof(now,'B')})).status===410);
  check('same circle cannot be provisioned again',(await c('provision',now)).status===409);
  check('lost namespace explicitly blocks provision',(await c('provision',now,{incident:true},'other')).status===503);
  check('new independent test namespace and Circle',(await c('provision',now,{},'fresh',small,'https://fresh.invalid')).status===201);
  check('new circle has fresh transport head',(await c('head',now,{},'fresh',small,'https://fresh.invalid')).head===0);
  check('new circle accepts new synthetic protected bytes, not old transport state',(await c('append',now,rec(now,'new-protection',0,8,19),'fresh',small,'https://fresh.invalid')).status===201);
  check('competing append test circle provisioned',(await c('provision',T,{},'race')).status===201);
  const competing=await Promise.all([c('append',T,rec(T,'left',0),'race'),c('append',T,{...rec(T,'right',0),proof:proof(T,'B')},'race')]);
  check('competing same-slot appends produce exactly one committed successor',competing.map(x=>x.status).sort().join(',')==='201,409'&&(await c('head',T,{},'race')).head===1);
  // A larger real SQLite payload test, not a gigabyte load test. Existing 16 MiB cap exceeded.
  check('large configured offer provisioned',(await c('provision',T,{},'large',large)).status===201);
  const records=272;for(let i=0;i<records;i++){
    const result=await c('append',T+i,rec(T+i,'bulk'+i,i,65536,i%256),'large',large);
    if(result.status!==201||result.seq!==i+1)throw Error('bulk append '+i+' '+JSON.stringify(result));
  }
  await driver.restart();const big=await c('head',T+records,{},'large',large);
  check('17 MiB actual payload persisted beyond old 16 MiB cap',big.bytes===17*1024*1024&&big.n===records&&big.head===records&&big.r===large.r);
  let invalid=false;try{await c('provision',T,{},'bad',offer(DAY+60,16,2));}catch(e){invalid=e.message==='invalid lab offer';}check('unsafe retention/admission coupling rejected',invalid);
  return passed;
}
