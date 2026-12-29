# ADR-0011: Postgres with tenant_id everywhere and forced row-level security

- Status: accepted
- Date: 2026-12-05
- Related: [11 data model](../design/11-data-model-and-keys.md#workspace-isolation)

## Context

The same images serve single-user installs and a multi-tenant hosted service. Tenant isolation is
security-critical and belongs in open code people audit. Products in this space increasingly run Postgres only.

## Decision

Postgres is the only database for the gateway in v1. Every table has `tenant_id` in the primary key, unique indexes and
foreign keys. RLS is enabled and **forced** on every tenant table. The application role is neither owner nor
`BYPASSRLS`. The tenant is set with `set_config(…, true)` inside an explicit transaction by one `WithTenant`
function, and queries also filter by tenant explicitly. Self-hosted installs are one tenant with the same schema.
SQLite comes later for single-tenant installs, behind the same repository interfaces and conformance suite.

## Consequences

- Two lines of defence. An RLS mistake still yields only ciphertext for secrets (per-tenant keys).
- Isolation tests run as the application role, with property tests across tenants.
- Small installs need a Postgres (in the compose file) until the SQLite mode exists.

## Alternatives considered

- **Schema or database per tenant:** strong isolation, heavy operations at scale. Kept as a placement option
  (dedicated cells) for large customers.
- **Postgres + SQLite from day one:** doubles queries and tests before there is demand.
