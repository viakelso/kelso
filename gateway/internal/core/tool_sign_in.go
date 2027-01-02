package core

import (
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// ToolSignIn is the sign-in by which a connection uses a service's MCP servers, for telling people what is wrong with it. It can
// be another one than the connection's own, so every text names its slot.
type ToolSignIn struct {
	Label string // the connection's
	Slot  string
	// OwnApp: it is made with an OAuth app of its own (manifest.MCPClientOwn).
	OwnApp bool
	// Rule is the provider's rule that lets AI agents in only there, nil without one.
	Rule *manifest.ProviderRule
	// Hosted: an app manages the workspace, and the OAuth app is that of its broker pool's host (37 OAuth apps). There is no admin
	// with these commands, and the account's person signs in again in the product.
	Hosted bool
}

func (s ToolSignIn) provider() string {
	if s.Rule == nil {
		return "the service"
	}
	return s.Rule.Provider
}

// ConnectAgain is what lets a Hosted account work at the MCP servers. stated: the host is known to have done its part.
func (s ToolSignIn) ConnectAgain(stated bool) string {
	const person = "the account's person connects it again in the product; the connection stays the same one"
	if stated {
		return person
	}
	return "the host of kelso states that its OAuth app is marked for AI agents at " + s.provider() + " (kelso-broker pool oauth-app for-agents), and after that " + person
}

// InSlot names a credential slot within a text. A connection's last error keeps the text alone, so the health report looks for
// this in it.
func InSlot(slot string) string { return "(credential slot " + slot + ")" }

// SignInCommand signs in to the slot.
func (s ToolSignIn) SignInCommand() string {
	cmd := "kelso connections oauth " + s.Label
	if s.Slot != brokerlocal.SlotDefault {
		cmd += " --slot " + s.Slot
	}
	return cmd
}

// AppCommand enters the client of the slot's OAuth app.
func (s ToolSignIn) AppCommand() string {
	return "kelso connections credential " + s.Label + " --slot " + brokerlocal.SlotMCPApp + " --client-id CLIENT_ID"
}

// Broken says what became of the sign-in and what an admin does about it, "" for a refusal that isn't about it.
// RefusalUpstreamError is here an answer of the server that it doesn't take the sign-in (grant.DetailSignInRefused).
func (s ToolSignIn) Broken(refusal string) string {
	in := InSlot(s.Slot)
	switch {
	case s.Hosted && refusal == grant.RefusalUpstreamError:
		return s.provider() + "'s MCP server refused this connection's sign-in " + in + ", and kelso doesn't use the API instead. The host of kelso checks that the " +
			"OAuth app is marked for AI agents and that the MCP API of this service is switched on for it; if a permission wasn't ticked, the account's " +
			"person connects it again in the product and ticks them all"
	case refusal == grant.RefusalOAuthRefreshRejected:
		return "the sign-in for the service's MCP servers " + in + " has expired or was withdrawn: an admin signs in again (" + s.SignInCommand() + ")"
	case refusal == grant.RefusalOAuthClientRejected && s.OwnApp:
		return "the service refused the OAuth app's client ID or secret for its MCP servers " + in + ": an admin enters the app's current ones (" +
			s.AppCommand() + ") and signs in again (" + s.SignInCommand() + ")"
	case refusal != grant.RefusalUpstreamError:
		return ""
	case s.Rule == nil:
		return "the service's MCP server refused this connection's sign-in " + in + ": an admin checks what it permits and signs in again (" +
			s.SignInCommand() + ")"
	}
	return s.Rule.Provider + "'s MCP server refused this connection's sign-in " + in + ", and kelso doesn't use the API instead. An admin checks that the " +
		"OAuth app is marked for AI agents, that the MCP API of this service is switched on for the app, and that every permission was ticked at " +
		"the sign-in, then signs in again (" + s.SignInCommand() + ")"
}

// Lacks says that the sign-in was granted too little for op.
func (s ToolSignIn) Lacks(op manifest.Op) string {
	lacks := "the sign-in for the service's MCP servers " + InSlot(s.Slot) + " lacks the permission " + strings.Join(op.Scopes, " or ") + ", which " + op.ID + " needs: "
	if s.Hosted {
		return lacks + "the account's person connects it again in the product, with a way to sign in that asks for it, and ticks it"
	}
	return lacks + "an admin signs in again (" + s.SignInCommand() + ") and ticks every permission"
}
