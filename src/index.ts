import { CircleDurableObject } from "./circle-object.ts";

export { CircleDurableObject };

export interface Env {
  CIRCLES: DurableObjectNamespace;
}

function problem(status: number, code: string, title: string): Response {
  return new Response(
    JSON.stringify({
      type: "about:blank",
      title,
      status,
      code,
    }),
    {
      status,
      headers: { "content-type": "application/problem+json", "cache-control": "no-store", ...(status===401?{"www-authenticate":'CirclePost-Signature realm="circlepost-v1"'}:{}) },
    },
  );
}

export default {
  async fetch(request: Request, _env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/healthz") {
      return Response.json({
        service: "CirclePost Protocol",
        implementation: "Cloudflare reference scaffold",
        status: "not-conformant",
      });
    }

    // CDA-D03: unassigned former draft route, independent of Circle/key state.
    // Do not read the body, resolve a Durable Object or consume a nonce.
    if (/^\/v1\/circles\/[^/]+\/welcomes\/?$/.test(url.pathname)) {
      return problem(404, "circlepost.resource_not_found", "Resource not found.");
    }

    // CDA-D13: receipt and shared cursor path families are unassigned.
    // Literal complete descendant segments, before any Circle/credential lookup.
    const segments = url.pathname.split("/");
    if (segments[1] === "v1" && segments[2] === "circles" && segments[3] &&
        segments.slice(4).some(s => ["receipts","delivery-receipts","read-receipts","endpoint-receipts","acknowledgements","acks","cursors","read-markers"].includes(s))) {
      return problem(404, "circlepost.resource_not_found", "Resource not found.");
    }

    if (url.pathname === "/v1" || url.pathname.startsWith("/v1/")) {
      return problem(
        501,
        "circlepost.reference_provider_incomplete",
        "CirclePost provider operations are not implemented; this scaffold fails closed.",
      );
    }

    return problem(404, "circlepost.route_not_found", "Route not found.");
  },
};
