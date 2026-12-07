# Accepted dev-only audit exceptions

`pnpm audit --audit-level=high` reports three advisories that cannot be fixed without a
major-version jump. None of them ship in the published packages
(`@certifieddata/payments`, `certifieddata-agent-commerce`).

| Package | Advisory | Reached via | Why it stays |
|---|---|---|---|
| `@faker-js/faker@7.6.0` | GHSA-qxc2-j82w-r537 | `@redocly/cli > @redocly/respect-core` (OpenAPI lint tooling, dev only) | Fix needs faker 10 (major); the Redocly CLI pins faker 7. Used only to lint our OpenAPI file in CI. |
| `@opentelemetry/propagator-jaeger@1.26.0` | GHSA-45rx-2jwx-cxfr | `@redocly/cli > @opentelemetry/sdk-trace-node` (dev only) | Fix needs 2.x (major); pinned by the Redocly CLI. |
| `zod@3.25.76` | GHSA-mrhx-c7xc-m3w5 | `packages/mock-server` (local mock server, not published) | Fix needs zod 4 (major). The mock server is only run locally against fixtures. |

All other high and critical advisories are fixed with same-major `pnpm.overrides` in `package.json`.
Revisit when `@redocly/cli` releases a version that bumps these, or when the mock server moves to zod 4.
