// Package mcpserver serves the gateway's MCP endpoint, /mcp (13 MCP surface, 05 MCP specifics).
//
// The endpoint speaks MCP streamable HTTP at the pinned revision (Revision, 2026-07-28: no protocol sessions,
// client capabilities in each request's _meta, server/discover instead of the initialize handshake) and answers
// clients of the previous revisions (2025-11-25, 2025-06-18) statelessly. The protocol layer is the official MCP Go SDK, run
// stateless; this package puts the gateway's own boundary in front of it and supplies the tools.
//
// The boundary, in order, for every request:
//
//  1. Origin: a request that carries an Origin header must come from the gateway's own origin (DNS rebinding).
//  2. Authentication: an access token for the /mcp resource (audience <origin>/mcp), with its DPoP proof when the
//     token is DPoP-bound (core.TokenService). Web-session cookies are never accepted here, so a browser can't be
//     made to call tools with ambient credentials. A failure is 401 with
//     WWW-Authenticate: Bearer resource_metadata="<origin>/.well-known/oauth-protected-resource/mcp" and the
//     scopes this surface serves as scope (the MCP authorization spec), plus a DPoP challenge, and a DPoP-Nonce when
//     the proof lacked the current nonce.
//  3. Bearer cap: a token that isn't DPoP-bound must be at level standard (05 DPoP; the token service also caps
//     its lifetime at 15 minutes when it mints it).
//  4. Rate: each principal has a request budget (Config.RequestLimit); past it, 429 rate_limited with Retry-After.
//  5. Scope: the token must hold a scope this surface serves; a tools/call whose tool needs a scope the token lacks
//     is answered 403 with error="insufficient_scope" (step-up, 05 MCP specifics). The problem names the missing
//     scope; the challenge's scope names it with the surface's scopes the token holds, so re-authorizing for it
//     loses nothing.
//  6. Body: bounded (Config.Bodies), exactly one JSON-RPC message (batches were removed from MCP in 2025-06-18). The
//     boundary reads the method and tool name with exact key matching, as the protocol layer does, and fails
//     closed: a body it can't read as one object with unique method, params and name keys (trailing data, a second
//     message, a repeated key) is refused with 400. Every tool handler checks the tool's scopes again.
//
// Refusals at the boundary are audit entries (rate limited per client address, IPv6 per /64, and over all
// addresses together); refusals inside a call are audited by the pipeline.
//
// Tools are built per request from the catalog the principal can see (core.Catalog), narrowed by the request's
// Kelso-View (24 The view; the gateway's middleware decodes it into the request context, view.FromContext), and sized
// by a token budget (24 MCP): the view's budget, else Config.Budget (5,000), each tool counted conservatively at
// bytes/3, never more than Config.ToolLimit (40) tools. While every op fits, each is a direct tool (github.issue.get
// becomes github_issue_get), compact: input schema with its field descriptions, annotations, no outputSchema. Otherwise
// the surface is in discovery mode (09 Catalog conventions): kelso_ops_search and kelso_op_describe to find ops, and
// one call tool per class (kelso_op_read, kelso_op_write, kelso_op_critical) taking {op, account, input}, so the MCP
// client can still confirm by class; the view's pinned ops stay direct tools within the same budget.
// kelso_approval_wait, kelso_content_release, kelso_ops_search, kelso_op_describe and kelso_session_info are always
// there (filtered by scope).
//
// Accounts (24 Accounts in MCP): a tool whose service has several usable accounts takes an account argument
// (kelso_account when the op's input has an account property), an enum of references (github@work) whose
// description names their identities and the view's default, required when no default applies. A call's account is
// chosen by the gateway's rules (Config.Accounts, routing.Accounts: named, the view's default, the only one; never a
// guess); a refusal lists the choices, and every result's structuredContent names its account with chosen_by.
//
// The server instructions are generated per request (instructions.go): the gateway, the view's profile and note,
// the accounts per service with their defaults and, in discovery mode, how to find ops, then the fixed part
// (results, markers, held calls, delimiters), at most MaxInstructions-MaxNotice bytes, leaving room for the notice
// kelso mcp puts before them. kelso_session_info says the same in full, with the focus and the tool mode.
// initialize and server/discover therefore read the catalog, and answer without the accounts when it can't be
// read; ping and notifications are answered without it.
//
// Every op call runs through the gateway pipeline (02 The call path) exactly like a REST call. Results are
// structuredContent {status, call, account, data, screening, decision} plus the same JSON as text. The class tools'
// outputSchema is the result wrapper; kelso_op_describe gives an op's, which wraps its output schema as the data
// property and drops from it every constraint a screening marker can break (see outputSchema). A dry run is asked for with the
// tools/call _meta key MetaDryRun. A call
// held for approval is not an error: status approval_required with the approval id, and the text tells the agent
// to wait with kelso_approval_wait and never to call the tool again (08 Agent experience). Refusals are isError results with a one-line actionable text
// and the RFC 9457 problem JSON (13 Errors), never values. Connector-supplied text (titles, effects, schema
// descriptions, refusal details) is cleaned before it reaches tool metadata or a refusal line: one line, no control
// or bidi characters, bounded length. One principal has at most Config.MaxWaits kelso_approval_wait calls open.
// kelso_content_release is offered only when the gateway can release withheld content.
//
// Tool lists change when connections, ceilings or policy constraints change. Clients of the pinned revision that
// hold a subscriptions/listen stream get notifications/tools/list_changed (only they are told listChanged; legacy
// clients have no stream that could carry it). Every Config.ListenPoll (at most MaxListenPoll, 30 s) and on
// CatalogChanged the stream re-validates the token's lineage (core.TokenService.CheckLineage: revoked family or
// ancestor, ended work session, expired family) and ends when it no longer holds; otherwise it re-reads the
// principal's catalog; one change is one notification, sent once the stream's tools are all installed (listGate).
// It ends after MaxListen in any case, so the access token is verified again on reconnection.
// One principal holds at most Config.MaxListens streams.
//
// Conformance: the tests here run the official MCP Go SDK's client against the endpoint at both revisions. The
// official MCP conformance suite runs against /mcp of a real gateway and against `kelso mcp` at both revisions in `make
// mcp-conformance` (conformance/mcp), with its expected failures in conformance/mcp/expected-failures.json.
package mcpserver
