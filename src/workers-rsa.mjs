// The RSA operations of CP-CA-001 with the WebCrypto of the Workers runtime.
// "RSA-RAW" is a Cloudflare extension made for blind signatures; other
// runtimes do not have it. Keys: {tokenKeyID, pkcs8, spki, ...}, base64 DER.
const der=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
export function workersRSA(keys){
 const imported=new Map();
 const once=(tokenKeyID,use)=>{
  const id=use+tokenKeyID;
  if(!imported.has(id)){
   const key=keys.find(k=>k.tokenKeyID===tokenKeyID);
   imported.set(id,use==="sign"
    ?crypto.subtle.importKey("pkcs8",der(key.pkcs8),{name:"RSA-RAW",hash:"SHA-384"},false,["sign"])
    :crypto.subtle.importKey("spki",der(key.spki),{name:"RSA-PSS",hash:"SHA-384"},false,["verify"]));
  }
  return imported.get(id);
 };
 return {
  blindSign:async(id,bytes)=>new Uint8Array(await crypto.subtle.sign("RSA-RAW",await once(id,"sign"),bytes)),
  verify:async(id,message,signature)=>crypto.subtle.verify({name:"RSA-PSS",saltLength:48},await once(id,"verify"),signature,message)
 };
}
