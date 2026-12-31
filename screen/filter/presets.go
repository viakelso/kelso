package filter

import (
	"maps"
	"slices"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// DefaultRules are the built-in rules every connection gets (presets, not admin-written, so they can't be loosened
// by preset keeps): secrets, one-time codes and auth links are dropped as spans, auth mail as whole items.
func DefaultRules() []screen.DataRule {
	return []screen.DataRule{
		{Name: "secrets", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindSecret}}, Action: screen.ActionDrop},
		{Name: "otp-spans", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindOTP}}, Action: screen.ActionDrop},
		{Name: "auth-links", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindAuthLink}}, Action: screen.ActionDrop},
		{Name: "auth-mail", Match: screen.Match{Item: screen.ItemAuthMail}, Action: screen.ActionDrop, Unit: screen.UnitItem},
	}
}

// markRules are DefaultRules for a connection whose sensitive text is let through (screen.SensitiveMark): each finding is
// flagged in the response and taken out of the log.
func markRules() []screen.DataRule {
	var out []screen.DataRule
	for _, r := range DefaultRules() {
		logged := r
		logged.Sinks = []string{sinkLog}
		r.Action, r.Sinks = screen.ActionFlag, []string{sinkResponse}
		out = append(out, r, logged)
	}
	return out
}

// DefaultLocks are the locks a connector's manifest suggests for a new connection (defaults.locks), as the locks of
// the connection labelled connection. They apply only once written into the policy document, which happens when the
// connection is added (policy.Store.EnsureConnection); nothing applies them on its own. The connector conformance run
// and tests use this to screen as a new connection is screened.
func DefaultLocks(d *manifest.Defaults, connection string) []screen.Lock {
	if d == nil {
		return nil
	}
	out := make([]screen.Lock, 0, len(d.Locks))
	for _, l := range d.Locks {
		out = append(out, screen.Lock{Connection: connection, Scope: maps.Clone(l.Scope), NeverPass: slices.Clone(l.NeverPass)})
	}
	return out
}
