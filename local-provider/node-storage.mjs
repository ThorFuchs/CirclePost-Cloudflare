// Durable Object SQLite storage shim over Node's built-in SQLite, the same
// minimal surface the local backup lab uses: sql.exec(...).toArray(),
// transactionSync and sync. One file per Circle and one for the namespace.
// It does not model Cloudflare replication, output gates or failover.
import {DatabaseSync} from "node:sqlite";

export function openStorage(file){
 const db=new DatabaseSync(file);
 db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;");
 let depth=0;
 const storage={
  sql:{
   exec(query,...args){
    args=args.map(a=>a instanceof ArrayBuffer?new Uint8Array(a):a);
    // Schema scripts (several statements, no bindings) run as one batch.
    if(args.length===0&&/;\s*\S/.test(query.trim().replace(/;\s*$/,""))){db.exec(query);return {toArray:()=>[]};}
    const rows=db.prepare(query).all(...args);
    return {toArray:()=>rows};
   }
  },
  transactionSync(fn){
   const name="circlepost_sp"+depth;
   db.exec(depth===0?"BEGIN IMMEDIATE":"SAVEPOINT "+name);depth++;
   try{
    const result=fn();depth--;
    db.exec(depth===0?"COMMIT":"RELEASE "+name);
    return result;
   }catch(error){
    depth--;
    db.exec(depth===0?"ROLLBACK":"ROLLBACK TO "+name+"; RELEASE "+name);
    throw error;
   }
  },
  // synchronous=FULL: a committed transaction is already durable here.
  async sync(){},
  close(){db.close();}
 };
 return storage;
}
