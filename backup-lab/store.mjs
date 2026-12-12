// Isolated persistent SQLite backup lab (transport feasibility), not a CirclePost implementation.
// Trusted synthetic test inputs stand for already verified proof and trusted time.
// No MLS, network auth, provider discovery, production recovery, or Push here.
const DAY=86400, SKEW=60, MAX_TIME=253402300799;
const okInt=(n,lo,hi)=>Number.isSafeInteger(n)&&n>=lo&&n<=hi;
export const offer=(r,bytes,rows)=>({r,bytes,rows});
function validateOffer(p){
  if(!okInt(p.r,DAY+SKEW+1,90*DAY)||!okInt(p.bytes,1,1_000_000_000)||!okInt(p.rows,1,200_000))throw Error('invalid lab offer');
  return JSON.stringify([p.r,p.bytes,p.rows]);
}
const reject=(status,reason)=>({status,reason});
// All SQL values bound; no async operations inside the transaction. Lab sequences
// deliberately use safe integers; production must use full exact UInt64 wire semantics.
export class CircleLab {
  constructor(storage,origin,circle,p){
    this.s=storage; this.origin=origin;this.circle=circle;this.p=p;this.profile=validateOffer(p);
    this.q=(sql,...args)=>this.s.sql.exec(sql,...args).toArray();
    this.one=(sql,...args)=>this.q(sql,...args)[0];
  }
  schema(){
    this.s.transactionSync(()=>{
      this.q('CREATE TABLE IF NOT EXISTS meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), origin TEXT NOT NULL, circle TEXT NOT NULL, policy TEXT NOT NULL, state TEXT NOT NULL, head INTEGER NOT NULL, floor INTEGER NOT NULL, last INTEGER NOT NULL, n INTEGER NOT NULL, bytes INTEGER NOT NULL)');
      this.q('CREATE TABLE IF NOT EXISTS keys (member TEXT PRIMARY KEY, keyid TEXT NOT NULL, active INTEGER NOT NULL)');
      this.q('CREATE TABLE IF NOT EXISTS nonces (member TEXT NOT NULL, keyid TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(member,keyid,nonce))');
      this.q('CREATE TABLE IF NOT EXISTS messages (seq INTEGER PRIMARY KEY, member TEXT NOT NULL, id TEXT NOT NULL, issued INTEGER NOT NULL, stored INTEGER NOT NULL, payload BLOB NOT NULL, UNIQUE(member,id))');
      this.q('CREATE INDEX IF NOT EXISTS expiry ON messages(stored)');
    });
  }
  meta(){return this.one('SELECT * FROM meta WHERE singleton=1');}
  gate(m,now,incident){return !incident&&m&&m.origin===this.origin&&m.circle===this.circle&&m.policy===this.profile&&okInt(now,m.last,MAX_TIME-this.p.r)&&['active','closed'].includes(m.state);}
  provision(now,incident=false){return this.s.transactionSync(()=>{
    const m=this.meta();if(incident||!okInt(now,0,MAX_TIME-this.p.r))return reject(503,'unqualified');
    if(m)return reject(409,'nonreuse');
    this.q('INSERT INTO meta VALUES (1,?,?,?,?,0,1,?,0,0)',this.origin,this.circle,this.profile,'active',now);
    for(const k of ['A','B'])this.q('INSERT INTO keys VALUES (?,?,1)',k,k+'-key');
    return {status:201};
  });}
  // Deliberately separate proof admission. Synthetic proof token is not real HTTP auth.
  admit(m,proof,now){
    const k=this.one('SELECT * FROM keys WHERE member=?',proof.member);
    if(!k||k.active!==1||k.keyid!==proof.key||!okInt(proof.expires,now+1,now+300))return reject(401,'proof');
    this.q('DELETE FROM nonces WHERE expires<=?',now);
    if(this.one('SELECT nonce FROM nonces WHERE member=? AND keyid=? AND nonce=?',proof.member,proof.key,proof.nonce))return reject(401,'replay');
    this.q('INSERT INTO nonces VALUES (?,?,?,?)',proof.member,proof.key,proof.nonce,proof.expires);
    this.q('UPDATE meta SET last=? WHERE singleton=1',now);
    return null;
  }
  // Logical expiry and counters in one atomic transaction. No arbitrary eviction.
  expire(m,now){
    const d=this.one('SELECT COUNT(*) AS n, COALESCE(SUM(length(payload)),0) AS bytes, MAX(seq) AS last FROM messages WHERE stored<=?',now-this.p.r);
    if(d.n){
      if(d.last!==m.floor+d.n-1||d.n>m.n||d.bytes>m.bytes)throw Error('invalid retained prefix');
      this.q('DELETE FROM messages WHERE stored<=?',now-this.p.r);
      this.q('UPDATE meta SET floor=?,n=n-?,bytes=bytes-? WHERE singleton=1',d.last+1,d.n,d.bytes);
    }
    this.q('UPDATE meta SET last=? WHERE singleton=1',now);
    return this.meta();
  }
  run(op,a){
    const {now,incident=false,proof}=a;
    if(op==='provision')return this.provision(now,incident);
    // Gate on every protected operation; absent scope is never auto-provisioned.
    let denial=this.s.transactionSync(()=>{
      const m=this.meta();if(!this.gate(m,now,incident))return reject(503,'unqualified');
      return this.admit(m,proof,now);
    });if(denial)return denial;
    try{return this.s.transactionSync(()=>{
      let m=this.meta();if(!this.gate(m,now,incident))return reject(503,'unqualified');
      const k=this.one('SELECT * FROM keys WHERE member=?',proof.member);if(!k||k.active!==1||k.keyid!==proof.key)return reject(401,'proof');
      m=this.expire(m,now);
      if(op==='head')return {status:200,head:m.head,floor:m.floor,state:m.state,n:m.n,bytes:m.bytes,r:this.p.r};
      if(op==='fetch'){
        if(!okInt(a.after,0,m.head))return reject(400,'cursor_ahead');
        if(a.after+1<m.floor)return reject(410,'cursor_expired');
        const rows=this.q('SELECT seq,id,length(payload) AS bytes FROM messages WHERE seq>? ORDER BY seq LIMIT 8',a.after);
        return {status:200,rows}; // 8*64 KiB lab page cap; no full payload returned
      }
      if(op==='close'){if(m.state!=='active')return reject(410,'closed');this.q("UPDATE meta SET state='closed' WHERE singleton=1");return {status:200};}
      if(m.state!=='active')return reject(410,'closed');
      if(op==='rotate'){this.q('UPDATE keys SET keyid=? WHERE member=?',a.newKey,proof.member);return {status:200};} // synthetic key change only
      if(op!=='append')throw Error('unknown lab operation');
      if(!okInt(a.size,1,65536)||!okInt(a.fill,0,255)||!okInt(a.issued,0,MAX_TIME-DAY))return reject(400,'record');
      const bytes=new Uint8Array(a.size).fill(a.fill), payload=bytes.buffer;
      const old=this.one('SELECT seq,stored,payload FROM messages WHERE member=? AND id=?',proof.member,a.id);
      if(old){const previous=new Uint8Array(old.payload);return old.seq-1===a.at&&previous.length===bytes.length&&previous.every((v,i)=>v===bytes[i])?{status:200,seq:old.seq,stored:old.stored}:reject(409,'conflict');}
      // Synthetic ID string plus separately supplied issued time. Production binds
      // issued to the actual canonical MessageID, not to an independent field.
      if(a.id!==`${a.issued}:${a.tag}`)return reject(400,'id');
      if(a.issued>now+SKEW)return reject(400,'future');
      if(now>=a.issued+DAY)return reject(410,'id_expired');
      if(a.at!==m.head)return reject(409,'predecessor');
      if(m.n+1>this.p.rows||m.bytes+a.size>this.p.bytes)return reject(429,'capacity');
      const seq=m.head+1;if(!Number.isSafeInteger(seq))throw Error('lab sequence overflow');
      this.q('INSERT INTO messages VALUES (?,?,?,?,?,?)',seq,proof.member,a.id,a.issued,now,payload);
      this.q('UPDATE meta SET head=?,n=n+1,bytes=bytes+? WHERE singleton=1',seq,a.size);
      if(a.abortBeforeCommit)throw Error('injected transaction abort');
      return {status:201,seq,stored:now};
    });}catch(e){if(e.message==='injected transaction abort')return reject(503,'injected_abort');throw e;}
  }
}
