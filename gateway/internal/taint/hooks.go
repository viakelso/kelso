package taint

import "viakelso.com/kelso/gateway/internal/core"

// Hooks builds the taint decorators around the call path's parts, the same way for the gateway (serve.go) and for
// tests, so the tests exercise what the gateway runs.
//
// Settings comes from the active policy's trust and modes sections (contentcfg.TaintSettings, compiled with Compile);
// nil means nobody is trusted, every connection is in audit mode and taint is on. Without the Tracker's Apps (the app
// registry) every app counts as automated, so an interactive app's reads taint the session they ran under.
type Hooks struct {
	Tracker     *Tracker
	Settings    SettingsSource   // nil: nobody trusted, audit mode, taint on
	Identities  Identities       // nil: no item references
	Permissions Permissions      // nil: no push lookups (collaborators other than the owner stay untrusted)
	Workspace   core.WorkspaceID // the workspace used when ctx carries no principal (watch intake)
}

// Runtime wraps the op runtime: descriptors carry the session's taint from the describe step on.
func (h Hooks) Runtime(inner core.OpRuntime) Runtime { return Runtime{Inner: inner, Taints: h.Tracker} }

// Policy wraps the policy engine: every decision, including dry runs over descriptors built elsewhere, sees the
// session's current taint.
func (h Hooks) Policy(inner core.PolicyEngine) Engine { return Engine{Inner: inner, Taints: h.Tracker} }

// Filter wraps the content filter with the injection rule layer.
func (h Hooks) Filter(inner core.ContentFilter) *Filter {
	return &Filter{Inner: inner, Settings: h.Settings, Identities: h.Identities, Permissions: h.Permissions,
		Workspace: h.Workspace}
}

// Delimiter is the pipeline's Delimiter hook.
func (h Hooks) Delimiter() Delimiter { return Delimiter{} }
