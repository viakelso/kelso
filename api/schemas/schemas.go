// Package schemas embeds the event formats (docs/design/23-events-and-watches.md): the event's JSON Schema
// (event.v1.json) and the latency classes with the event type vocabulary (latency-classes.json, generated from
// pkg/latency, which a test keeps equal). Standard library only, so the broker may import it.
//
// The files are a public contract (docs/design/36-contracts.md). They include the agent
// interface's documents: the Kelso-View header, the CLI's config.toml and a profile directory's profile.json.
package schemas

import _ "embed"

// EventV1 is the JSON Schema (2020-12) of an event as a subscription delivers it.
//
//go:embed event.v1.json
var EventV1 []byte

// LatencyClasses is every service event type's latency class, the class caps and kelso's own event types.
//
//go:embed latency-classes.json
var LatencyClasses []byte

// UserAssertionV1 is the JSON Schema of the assertion a managing app signs for a user, as {header, claims}
// (docs/design/37-managed-workspaces.md, Acting for a user; not built yet).
//
//go:embed user-assertion.v1.json
var UserAssertionV1 []byte

// ManagedAnswersV1 is the JSON Schema of what a managing app is answered, by kind of answer in $defs: the form of each
// refusal, and where can_pass and history must be (docs/design/37-managed-workspaces.md, Refusals; not built yet).
//
//go:embed managed-answers.v1.json
var ManagedAnswersV1 []byte

// The agent interface (docs/design/24-agent-interface.md).

// KelsoViewV1 is the JSON Schema of the Kelso-View header's document (sdk/go/view).
//
//go:embed kelso-view.v1.json
var KelsoViewV1 []byte

// CLIConfigV1 is the JSON Schema of the CLI's user config, config.toml, as decoded to JSON.
//
//go:embed cli-config.v1.json
var CLIConfigV1 []byte

// ProfileDirV1 is the JSON Schema of profile.json, the file of a CLI profile directory.
//
//go:embed profile-dir.v1.json
var ProfileDirV1 []byte
