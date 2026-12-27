# Contributing

Thank you for your interest. CirclePost-Cloudflare is a pre-release that one person maintains in spare time, so an answer can take a while. Everyone here follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Where to say what

- **A weakness in security:** never in a public issue. [SECURITY.md](SECURITY.md) says how to report it privately.
- **A bug or an idea:** open an issue. Search for an existing one first.
- **Something about the protocol:** it is decided in [CirclePost-Spec](https://github.com/ThorFuchs/CirclePost-Spec), not here. A gap or a contradiction in the text is an issue there.
- **A larger change:** open an issue before you write it, so that nobody works for nothing. A small fix can be a pull request right away.

## Check your change

You need Node 22.19 or later, npm and OpenSSL. None of these commands needs a Cloudflare account, and none deploys anything.

```bash
npm ci
npm test
npm run check
npm run deploy:check
npm run local:selftest
npm run workerd:selftest
```

After a change to `schema-store.sql`, run `npm run schema:build` first. Do not edit `vendor/`: the files are copies from CirclePost-Spec.

## Pull requests

- One change for each pull request, against `main`. Say why, and link the issue.
- Say which checks you did not run. CI runs them all.
- Add a line under "Unreleased" in the [changelog](CHANGELOG.md) if somebody who uses this would notice the change.
- Write English in short sentences. Do not claim conformance, security or readiness for production.
- Never put an account, a key, a token or the address of a deployed service into a change.

Your contribution is under the [Apache License 2.0](LICENSE), like the rest (section 5 of the licence). There is no other agreement to sign.
