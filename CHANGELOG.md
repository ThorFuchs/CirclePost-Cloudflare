# Changelog

All notable changes of the Delivery Service on Cloudflare. There is no version yet: use the current `main`, or name a commit. The dates are those of the merge.

## Unreleased

**2026-12-28**

- The website has a start page, and the guide for the deployment is on it.

**2026-12-25**

- A deployable Worker with a setup page at `/setup` and a Deploy button. The Worker answers 503 until its operator has set it up. See [how to deploy it](docs/deploy.md).

**2026-12-24**

- Documentation site, and a page that explains how the service is built and how to run it on a computer.

**2026-12-22**

- The Delivery Service runs in `workerd` with one Durable Object for each Circle, with client admission.
- Fixed: a service that held more than 128 messages answered 503 for ever after a restart.
- Fixed: an unsigned request could find out whether a Circle exists.
- Fixed: 503 answers after a quiet period.
- Push routes answer 501 after all other checks.
- The shared boundary values and request cases of the specification (CP-E09 to CP-E12) run as tests, in Node and in `workerd`.

**2026-12-12**

- The implementation moved here from the specification repository, for edition 0.1.0-draft.23.
