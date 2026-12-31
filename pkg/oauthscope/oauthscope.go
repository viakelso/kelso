// Package oauthscope holds the rules about kelso's OAuth scopes (docs/design/05 Scopes) that the gateway and its
// clients both apply, so they can't drift apart.
package oauthscope

import "strings"

// SessionOnly reports whether scope s is one no standard token family holds: the admin areas, for user sessions
// only, and deciding approvals. Today no agent holds them; devices and standard authorization-code families have them
// dropped; only a top family, minted from a web session with a fresh passkey assertion, carries them. admin:propose
// is not one of them: proposing a change set grants nothing (30 Agent-driven setup), so a device or an agent may hold
// it.
func SessionOnly(s string) bool {
	return (strings.HasPrefix(s, "admin:") && s != "admin:propose") || s == "approvals:decide"
}
