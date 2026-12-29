# ADR-0059: Probe each instance's edition and version at the broker, let ops declare what they need, and give a connection API surfaces with their own or shared credential slots

- Status: accepted; surfaces are built, instance probes are not yet
- Date: 2026-12-09
- Deciders: owner, maintainers
- Related: [31 Service versions](../design/31-rules-and-reach.md#service-versions-and-capabilities),
  [31 Surfaces](../design/31-rules-and-reach.md#several-api-surfaces-and-credentials),
  [06 Identity probe](../design/06-broker-protocol-and-grants.md#identity-probe),
  [06 Manifest versions](../design/06-broker-protocol-and-grants.md#manifest-versions)

## Context

Jira Cloud and Data Center, GitLab CE and EE and Mattermost releases differ in routes and features; today a
connector handles this ad hoc. Some services expose several APIs with different credentials, and some products share
one sign-in: an Atlassian Cloud site serves Jira and Confluence with one API token or one OAuth consent, and
Atlassian runs one remote MCP server for its products.

## Decision

1. A manifest declares an `instance` probe (sent by the broker with the credential, next to the identity probe) and how
   to read `edition` and `version`. The broker re-probes on connect, on a schedule (a setting) and after a `404`/`410`
   on a known route, and stores the result as the connection's **capabilities**.
2. Ops and routes declare `requires` (editions, semver range, features). The catalog hides ops whose needs aren't
   met (`unavailable_on_instance`); the broker refuses routes of another edition. Capabilities only choose routes and
   hide ops, never classify or decide, and every route of an op has the same class.
3. One connector per product, with editions as variants.
4. A manifest declares **surfaces** (base, fence, auth, slot); ops name their surface; the broker injects that
   surface's slot. Surfaces may share a slot. Each slot's probe must name the pinned account unless the surface
   declares `account: org`, which the page shows. Which surfaces a connection reaches is part of its ceiling
   (`surfaces`), narrowed at once and widened like any ceiling; a missing credential hides its surface's ops.
5. Products behind one sign-in are surfaces of one connection: the `atlassian` connector has the surfaces `jira`,
   `confluence` (sharing the site's slot) and `mcp` (Atlassian's remote MCP server, Cloud only: on the same slot when
   the connection uses an API token, which the server accepts if the organisation's admin allows it; its own slot with
   Atlassian's OAuth 2.1 consent when the connection uses OAuth). Data Center products, separate servers with their own
   tokens, are one connection each.

## Consequences

- Self-hosted instances show only what works there, and errors say what the instance lacks.
- One Atlassian sign-in serves every product of a site, with one account pin and one service in the permissions.
- Detection relies on vendor fields that are partly undocumented (Jira Data Center's `deploymentType`, Mattermost's
  `X-Version-Id`) and on Atlassian's MCP endpoint and admin setting; each probe gets a conformance fake and a check
  against real instances.

## Alternatives considered

- **Probe in the gateway**: some probes need the credential.
- **One connector per edition**: duplicated ops and settings for one product.
- **One connection per product of a shared sign-in**: the owner signs in several times, and one account's policy is
  split across connections.
