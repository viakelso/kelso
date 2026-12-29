// Package apps holds the end-to-end tests of apps on kelso, with a
// registered app (conformance/e2e/exampleapp) consented by a user, watching all ten connectors' fakes
// through the real gateway and a real broker, consuming events by long-poll and by SSE, acting back with the common
// writes under policy, approvals decided on kelso's approval page, agents minted with taint_from, and the faults
// the event path must survive.
//
// The tests build the real binaries (kelso-gateway and kelso-broker with their kelso_e2e hooks, kelso) and run them
// as processes against a throwaway Postgres schema and the fakes of conformance/fakes, through the dev stack of
// conformance/testkit/stack. Nothing leaves loopback. The shared harness is in the harness*_test.go files; all code
// is in _test.go files: this package has no API.
package apps
