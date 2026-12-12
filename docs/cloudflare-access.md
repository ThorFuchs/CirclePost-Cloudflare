# Cloudflare Access in front of the Worker

Moved from CirclePost-Spec design note CP-02B §4.1 by erratum CP-E01. The rules of CP-02B §2 (no `Authorization` or `Cookie` towards the Delivery Service, no rewriting, no colliding header names) apply unchanged.

## Patterns

- **App only (shared secret per app build):** an Access policy of type Service Auth with a service token. The client sends `CF-Access-Client-Id` and `CF-Access-Client-Secret` on every request. The secret is as strong as a static key in the binary.
- **Per user:** an identity provider login in the app. The app then sends the Access JWT as a header, not as a cookie: native clients must not send `CF_Authorization` cookies, and the CirclePost SDK switches cookies off (`URLSessionConfiguration.ephemeral`, `httpShouldSetCookies = false`).
- **Edge:** Access validates at the edge and forwards `Cf-Access-Jwt-Assertion` to the Worker. CirclePost ignores that field.
- **Configuration:** no transform rules on the CirclePost host (rule 2).

Unverified: whether Access forwards cookies or the service-token headers to the Worker. This must be checked in a real deployment before relying on it.

