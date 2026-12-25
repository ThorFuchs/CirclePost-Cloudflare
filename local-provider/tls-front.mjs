// Ends TLS in front of the local harness and passes the bytes on unchanged; it
// does not interpret HTTP. LOCAL TEST HARNESS ONLY.
// node tls-front.mjs <certificate.pem> <key.pem> <TLS port> <harness port>
import {createServer} from "node:tls";
import {connect} from "node:net";
import {readFileSync} from "node:fs";
const [cert,key,port,target]=process.argv.slice(2);
const server=createServer({cert:readFileSync(cert),key:readFileSync(key),minVersion:"TLSv1.2",ALPNProtocols:["http/1.1"]},client=>{
 const upstream=connect(Number(target),"127.0.0.1");
 client.pipe(upstream).pipe(client);
 client.on("error",()=>upstream.destroy());upstream.on("error",()=>client.destroy());
 client.on("close",()=>upstream.destroy());
});
server.listen(Number(port),"127.0.0.1",()=>console.log("listening"));
