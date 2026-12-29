// Package agentiface holds the end-to-end runs of the agent interface
// (docs/design/24-agent-interface.md, Examples): the three examples of design 24 scripted against a real
// `kelso-gateway serve` and a real broker with the service fakes, each once through the CLI (kelso status, generated
// commands, kelso call, approvals) and once through `kelso mcp` with the official MCP Go SDK client.
//
//   - Example 1 (TestOneAccountPerService): one login, one account per service, no names; discovery mode with a pin
//     made direct; a write held (exit 5) and waited for; the skill installed.
//   - Example 2 (TestTwoAccountsInOneFolder): two GitHub accounts behind aliases, a folder entry with a note and no
//     default: account_ambiguous with the choices, an explicit account, the via line, a held write naming its
//     account, then the folder's default.
//   - Example 3 (TestChildProfileInFolder): a child profile (acme-ro) and its parent (acme) for one folder with the
//     child as default: a write the gateway refuses (not_found), profile_not_allowed, profile_ambiguous where no
//     default applies, and kelso mcp serving the child there (it stands in for its parent).
//
// The CLI runs as a user would: a private HOME with config.toml in its user config directory, never
// KELSO_CONFIG_DIR. Nothing leaves loopback; the service fakes of conformance/fakes answer every call. All code is
// in _test.go files: this package has no API.
package agentiface
