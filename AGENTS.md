# Repository instructions

- This is an implementation of the CirclePost Protocol on Cloudflare. The specification is CirclePost-Spec; never redefine wire semantics here. Disagreements become erratum proposals in CirclePost-Spec.
- Target exactly one edition (see `package.json` → `circlepost.edition`). Update `vendor/circlepost-spec/` and its `SHA256SUMS` only together with that edition.
- Never deploy, create Cloudflare resources or credentials, or claim conformance or qualification without explicit authorization and evidence.
- Keep the Worker fail-closed: 503 until its operator has set it up, and whenever stored settings and code disagree. The setup page is the only way in for an operator.
- Run `npm test`, `npm run deploy:check`, `npm run local:selftest` and `npm run workerd:selftest` before pushing.
