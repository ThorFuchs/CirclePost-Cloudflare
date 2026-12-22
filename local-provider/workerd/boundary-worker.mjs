// workerd side of boundaries-selftest.mjs: one Durable Object that runs the
// operations of boundary-host.mjs on its own SQLite storage. TEST ENTRY ONLY.
import {DurableObject} from "cloudflare:workers";
import {BoundaryHost} from "../boundary-host.mjs";

export class BoundaryObject extends DurableObject {
 #host=new BoundaryHost(async()=>{await this.ctx.storage.deleteAll();return this.ctx.storage;});
 async fetch(request){return Response.json(await this.#host.run(await request.json()));}
}
export default {fetch(request,env){return env.BOUNDARIES.get(env.BOUNDARIES.idFromName("boundaries")).fetch(request);}};
