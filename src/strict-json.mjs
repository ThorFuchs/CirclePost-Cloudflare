// Runtime extraction of the existing AC-05 bounded wire design parser.
// One reusable strict JSON primitive for rotation and subsequent formation.
// Historical design source remains immutable; consolidate on promotion.
const OTHER_BYTES=16384;
const check=(x,message="invalid CirclePost representation")=>{if(!x)throw new Error(message);};
const digits=s=>typeof s==="string"&&/^(0|[1-9][0-9]*)$/.test(s)&&s===s.trim();
function scalar(s){
 for(let i=0;i<s.length;i++){
  const n=s.charCodeAt(i);
  if(n>=0xd800&&n<=0xdbff){check(i+1<s.length&&s.charCodeAt(i+1)>=0xdc00&&s.charCodeAt(i+1)<=0xdfff,"unpaired surrogate");i++;}
  else check(n<0xdc00||n>0xdfff,"unpaired surrogate");
 }
 return s;
}
export function strictJSON(bytes,{maxBytes=OTHER_BYTES,maxDepth=16,maxMembers=128,maxItems=128}={}){
 check(bytes instanceof Uint8Array&&bytes.byteLength>0&&bytes.byteLength<=maxBytes,"JSON byte limit");
 check(!(bytes[0]===0xef&&bytes[1]===0xbb&&bytes[2]===0xbf),"BOM prohibited");
 const s=new TextDecoder("utf-8",{fatal:true}).decode(bytes);let i=0;
 const ws=()=>{while(i<s.length&&" \t\r\n".includes(s[i]))i++;};
 function string(){
  check(s[i]==='"',"expected string");const start=i++;
  while(i<s.length){
   const c=s[i++];
   if(c==='"')return scalar(JSON.parse(s.slice(start,i)));
   if(c==="\\"){check(i<s.length,"truncated escape");i++;}
   else check(c.charCodeAt(0)>=32,"raw JSON control");
  }
  throw Error("unterminated string");
 }
 function value(depth){
  check(depth<=maxDepth,"JSON nesting bound");ws();const c=s[i];
  if(c==='"')return string();
  if(c==="{"){
   i++;ws();const o={},names=new Set();
   if(s[i]==="}"){i++;return o;}
   for(;;){
    ws();const k=string();check(!names.has(k)&&names.size<maxMembers,"duplicate or excessive object names");names.add(k);
    ws();check(s[i++]===":","object separator");
    Object.defineProperty(o,k,{value:value(depth+1),enumerable:true,writable:true,configurable:true});
    ws();const d=s[i++];if(d==="}")return o;check(d===",","object delimiter");
   }
  }
  if(c==="["){
   i++;ws();const a=[];if(s[i]==="]"){i++;return a;}
   for(;;){check(a.length<maxItems,"array bound");a.push(value(depth+1));ws();const d=s[i++];if(d==="]")return a;check(d===",","array delimiter");}
  }
  for(const [literal,v] of [["true",true],["false",false],["null",null]])if(s.startsWith(literal,i)){i+=literal.length;return v;}
  check(c!==undefined&&c>="0"&&c<="9","canonical integer token required");
  const start=i++;while(i<s.length&&s[i]>="0"&&s[i]<="9")i++;
  const raw=s.slice(start,i);check(raw.length<=16&&digits(raw),"integer token syntax/length");
  const n=Number(raw);check(Number.isSafeInteger(n)&&String(n)===raw,"integer precision");return n;
 }
 const result=value(1);ws();check(i===s.length,"trailing JSON");return result;
}
