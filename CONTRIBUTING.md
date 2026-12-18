# Contributing

Thank you for your interest in contributing to CertifiedData Agent Commerce.

## Before you contribute

Read [PUBLIC_PRIVATE_BOUNDARY.md](./PUBLIC_PRIVATE_BOUNDARY.md) to see what this public repo contains.

## Source-of-truth rule

Machine-readable artifacts are canonical; prose docs are explanatory only. If the same concept appears in several places, change the canonical source first and make every other surface match it. Do not introduce drift.

| Surface | Canonical source |
| --- | --- |
| REST endpoints and contracts | `openapi/certifieddata-agent-commerce-v1.openapi.yaml` |
| Events and webhook payloads | `asyncapi/certifieddata-agent-commerce-events-v1.asyncapi.yaml` |
| Resource and shared data models | `schemas/common/*.json`, `schemas/resources/*.json` |
| Lifecycle / state transitions | `schemas/state-machines/*.json` |
| Limits and bounds | `constraints.json` |
| Error codes | `schemas/errors/error-catalog.json` |
| Capabilities | `schemas/capabilities/capabilities.json` |
| Discovery map | `api-manifest.json` |

If you change a resource field, change it in `schemas/resources/{resource}.schema.json` first. OpenAPI and AsyncAPI reference it via `$ref`; do not redefine it elsewhere. `llms-full.txt` is a navigation layer that points at these files; it does not replace them.

## Conventions

- Prefer explicit schemas and enums over prose; avoid unconstrained `metadata: object`.
- Mutating endpoints must support idempotency.
- Timestamps are RFC 3339 UTC strings; money amounts are integer minor units.
- List endpoints use the shared pagination envelope.
- Resources and events include realistic examples.
- Use the existing ID prefixes; do not add new ones without discussion.
- Keep to the public contract layer: do not document private implementation details.

## Consistency check

Before submitting a PR, confirm your change is consistent across:

- JSON Schema (canonical)
- OpenAPI (if a REST-exposed field)
- AsyncAPI (if event-emitted)
- SDK types (derived)
- examples/json (illustrative)
- docs (explanatory)

## Test vectors

If you add a new error code, state transition, or webhook behavior, add a corresponding test vector in `test-vectors/`.

## Enum registries

New enum values go in `schemas/enums/` first. Do not add values only to prose or only to OpenAPI.

## Changesets

This repo uses [changesets](https://github.com/changesets/changesets) for versioning.

Run `pnpm changeset` before your PR to record the change type (patch/minor/major) for affected packages.

## Pull request

- Title: short imperative (e.g. `Add settlement.canceled status to state machine`)
- Body: explain what changed and why; reference the canonical source being updated
