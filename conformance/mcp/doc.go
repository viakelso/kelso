// Package mcp runs the official MCP conformance suite against kelso's MCP surface.
//
// The suite (@modelcontextprotocol/conformance, pinned with its lockfile in tools/mcp-conformance) tests MCP
// servers by URL as an unauthenticated client. kelso's surface is reached two ways, the legs:
//
//   - LegHTTP: the gateway's /mcp, through Relay, a loopback front that adds the access token and DPoP proof every
//     MCP client of the gateway must send and changes nothing else;
//   - LegStdio: `kelso mcp`, the CLI's stdio server, through Bridge, a loopback HTTP front for a stdio server.
//
// Each leg runs every scenario of the suite's frozen requirement set for each revision kelso serves (Revisions):
// `conformance server --requirements <revision>`. Scenarios that don't apply to kelso are expected failures,
// listed in expected-failures.json with a kind and a reason (see Kind); the suite fails the run on any other
// failure, and on an expected failure that passes. Core scenarios are excused only check by check (whole only as
// KindTransport on the stdio leg), and each must record a passing check on the HTTP leg unless all it records is
// excused as KindDesign (Result.CoreRan).
//
// What the suite doesn't cover: every tools-call-* scenario calls one of the suite's fixture tools, so the official
// suite never exercises tools/call against kelso. tools/call is covered by kelso's own tests (gateway/internal/mcpserver,
// with the official Go SDK's client, and conformance/e2e TestCoreFlow). A green run means "conformant except the
// expected failures", never "passes the official suite".
//
// The end-to-end test that starts a gateway with fake brokers and services and drives both legs is
// conformance/e2e TestMCPConformance (`make mcp-conformance`); it uses the e2e harness, which lives in that
// package's test files.
package mcp
