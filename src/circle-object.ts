/**
 * Design scaffold for one SQLite-backed Durable Object per Circle.
 *
 * Do not access storage from this disabled shell, including its constructor.
 * C03 must create the native DeliveryStore only after trusted routing and
 * qualified namespace/formation admission; the same component is exercised
 * in the C02 local Durable Object harness. No private operation is enabled until CirclePost authentication (OI-01),
 * formation binding (OI-02), and the corresponding conformance tests
 * have been implemented. This class intentionally fails closed.
 */
export interface CircleObjectEnv {}

export class CircleDurableObject {
  constructor(
    private readonly state: DurableObjectState,
    private readonly _env: CircleObjectEnv,
  ) {}

  async fetch(_request: Request): Promise<Response> {
    return new Response(
      JSON.stringify({
        type: "about:blank",
        title: "Circle Durable Object scaffold is not operational",
        status: 501,
        code: "circlepost.reference_provider_incomplete",
      }),
      {
        status: 501,
        headers: { "content-type": "application/problem+json", "cache-control": "no-store" },
      },
    );
  }
}
