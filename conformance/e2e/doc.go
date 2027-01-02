// Package e2e holds the end-to-end tests. They build the real binaries
// (kelso-gateway, kelso-broker, kelso), run them as processes against a throwaway Postgres and the service fakes of
// conformance/fakes, and drive the flows kelso must support the way people and agents do: a browser with a virtual
// passkey for the owner, the CLI for the device sign-in and audit verification, the Go SDK for agents. The whole
// managed-workspace stories live in the managed subpackage and run in the e2e-apps shard.
//
// The gateway and the broker are built with the kelso_e2e build tag (conformance/testkit/stack.Bins): the broker's
// hook points its outbound connections at the fakes (KELSO_E2E_SERVICES), the gateway's shortens its audit
// checkpoint interval (KELSO_E2E_AUDIT_CHECKPOINT_INTERVAL) and, for one test, the life of the brokers' certificates
// (KELSO_E2E_BROKER_CERT_LIFE) or the deletion-job polling interval (KELSO_E2E_DELETION_INTERVAL). Both date the services' own rules by
// KELSO_E2E_PROVIDER_RULES_FROM. With their variables unset they behave as released, and the CLI is built exactly as released. TestReleaseBinariesHaveNoE2EHooks checks the default builds have no
// hook. Nothing leaves loopback. All code is in _test.go files: this package has no API.
package e2e
