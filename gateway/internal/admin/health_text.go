package admin

import (
	"fmt"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/policy"
)

// The health view's words for people (22 Screens: Health), one set per locale: each issue's summary and its fix
// label. Codes, actions, commands, op names and the connector's setup guide help stay as they are.

type healthWords struct {
	pending, adopt             string
	disabled, enable           string
	unassigned, startBroker    string
	offline, checkBroker       string
	refused                    func(reason string) string
	endRefusal                 string
	signInExpired, signInAgain string
	clientRejected, giveSecret string
	// Of the sign-in for the service's MCP servers, which the service's API doesn't use.
	toolSignInExpired, toolClientRejected, toolSignInRefused string
	hostApp                                                  string
	askHost                                                  func(connector string) string
	moved, enterAgain                                        string
	missing, addCredential                                   string
	mcpOnly                                                  string
	mismatch, renamed                                        string
	heldElsewhere, freeAccount                               string
	forPinned                                                func(label string) string
	rejected, pasteNew                                       string
	unchecked, checkNow                                      string
	watchFailing                                             func(n int) string
	checkCredential                                          string
	budgetShared                                             func(sources, others int) string // others 0: unknown
	loosen                                                   string
	dailyLimit                                               func(server string, used, limit int) string
	untilDayEnds                                             func(t time.Time) string
	agentSignIn                                              func(provider string, from time.Time, inForce bool) string
	signInForAgents                                          string
	watchDegraded                                            func(n int) string
	nothingToDo                                              string
	pausedByPolicy                                           func(n int) string
	allowReadOp                                              string
	policyDenied                                             func(op string) string
	addRule                                                  string
	floorDenied                                              func(op string) string
	nothingOnConnection                                      string
	taintDenied                                              func(op string) string
	newSession                                               string
	ceilingDenied                                            func(op string) string
	widenCeiling                                             string
	inflight, waitInflight                                   string
	rateLimited, waitRetry                                   string
	brokerUnreachable                                        func(op string) string
	callFailed                                               func(op, code, refusal string) string
	personShared, ownOrAllow                                 string
	kindUnknownShared                                        string
}

var healthEn = healthWords{ //nolint:gosec // G101: words for people, not a credential
	pending:     "A broker's operator created this connection on the broker host; it takes no calls until it is adopted.",
	adopt:       "Adopt it",
	disabled:    "The connection is disabled; only the broker host can enable it again.",
	enable:      "Enable it on the broker host. If it stays disabled, wait a moment and run the command again",
	unassigned:  "No broker holds this connection yet: none of its group's brokers has recorded it.",
	startBroker: "Start a broker in its group",
	offline:     "The broker that holds this connection isn't connected to the gateway, so no call can reach the service.",
	checkBroker: "Check the broker is running",
	refused: func(reason string) string {
		return "The gateway refuses the broker that holds this connection: " + reason + "."
	},
	endRefusal:         "Fix the reason for the refusal",
	signInExpired:      "The service no longer renews this connection's sign-in: its refresh token expired or was revoked, so every call fails until you sign in again.",
	signInAgain:        "Sign in to the service again",
	clientRejected:     "The service refused the OAuth app's client ID or secret when the broker renewed the sign-in: the secret was reset or deleted.",
	toolSignInExpired:  "The service no longer renews this connection's sign-in for its MCP servers: it expired or was withdrawn, so every call that goes there fails until you sign in again. The connection's other sign-in is not affected.",
	toolClientRejected: "The service refused the client ID or secret of the OAuth app for its MCP servers: the secret was reset or deleted, or the app was removed.",
	toolSignInRefused:  "The service's MCP server refuses this connection's sign-in, so every call that goes there fails. kelso doesn't use the service's API instead.",
	giveSecret:         "Give the broker the app's current client secret",
	hostApp:            core.HostAppText,
	askHost: func(connector string) string {
		return "Tell the host of the broker pool that it is about " + connector
	},
	moved: "The connection now goes to a server that its stored token or app secret wasn't entered for, so the broker doesn't use it. " +
		"Check the server first.",
	enterAgain: "Enter the credential again",
	missing:    "The connection has no credential, so the broker can't call the service.",
	mcpOnly: "The connection has a credential for the service's MCP server only, so the server's tools can be used, but the " +
		"service's own operations can't.",
	addCredential: "Add a credential",
	mismatch:      "The credential belongs to another account than the one the connection is pinned to.",
	heldElsewhere: "Another connection of this broker holds this connection's account, so its account id can't be brought up to date. " +
		"Calls go on.",
	freeAccount: "Remove one of the two connections, or let this one share the account",
	forPinned:   func(label string) string { return label + " for the pinned account" },
	rejected:    "The service refused the credential: it expired, was revoked, or lost access.",
	pasteNew:    "Paste a new credential",
	unchecked:   "The credential hasn't been checked through the gateway yet.",
	checkNow:    "Check it now",
	renamed:     "The account has another address at the service now. Rules may name the old one, so kelso takes the new one only when somebody signs in again.",
	watchFailing: func(n int) string {
		return plural(n, "event source", "event sources") + " can't poll the service; their watches pause if it lasts."
	},
	checkCredential: "Check the credential",
	budgetShared: func(sources, others int) string {
		o := "other connections of the same account or app"
		if others > 0 {
			o = plural(others, "other connection", "other connections") + " of the same account or app"
		}
		return plural(sources, "event source delivers", "event sources deliver") + " events later than the watches allow: " +
			"the connection shares a poll budget with " + o + ", and their watches together need " +
			"more polls than the service allows them."
	},
	loosen: "Accept a looser latency on some watches, or remove some",
	dailyLimit: func(server string, used, limit int) string {
		if server != "" {
			server = " " + server
		}
		return fmt.Sprintf("Today's calls to the service's MCP server%s are near the service's own limit: about %d of %d, over all "+
			"connections to this service. At the limit the service refuses calls; kelso can't raise it.", server, used, limit)
	},
	untilDayEnds: func(t time.Time) string {
		return "Make fewer calls until the service's day ends at " + t.UTC().Format("15:04") + " UTC"
	},
	agentSignIn: func(provider string, from time.Time, inForce bool) string {
		when := "From " + from.UTC().Format(time.DateOnly) + " on, "
		if inForce {
			when = "Since " + from.UTC().Format(time.DateOnly) + ", "
		}
		return when + provider + " lets AI agents in only by its MCP servers (its own rule, not a setting of kelso), and this " +
			"connection has no sign-in for them. Without it agents can't use the connection."
	},
	signInForAgents: "Add the sign-in for AI agents",
	watchDegraded: func(n int) string {
		return plural(n, "event source", "event sources") + " deliver events later than usual (the service limits or slows the polls)."
	},
	nothingToDo: "Nothing to do; it recovers on its own",
	pausedByPolicy: func(n int) string {
		return plural(n, "watch is", "watches are") + " paused because the policy no longer allows their read op."
	},
	allowReadOp: "Allow the read op in the policy",
	policyDenied: func(op string) string {
		return "The policy denied the last call" + onOp(op) + ". If agents should be able to make it, a rule must allow it."
	},
	addRule: "Add a policy rule",
	floorDenied: func(op string) string {
		return "The gateway's floor denied the last call" + onOp(op) + "; no policy rule can allow it."
	},
	nothingOnConnection: "Nothing to change on the connection",
	taintDenied: func(op string) string {
		return "The last call" + onOp(op) + " was denied in a work session that had read untrusted content."
	},
	newSession: "Start the task in a new work session",
	ceilingDenied: func(op string) string {
		return "The broker's ceiling refused the last call" + onOp(op) + ": the connection may not do this at the broker."
	},
	widenCeiling:      "Widen the ceiling on the broker host",
	inflight:          "The broker had as many calls in flight as it allows (its own limit, not the service's); calls work again as those finish.",
	waitInflight:      "Wait for the calls in flight to finish",
	rateLimited:       "The service or the broker's budget limited the calls; they work again after the retry time.",
	waitRetry:         "Wait for the retry time",
	brokerUnreachable: func(op string) string { return "The last call" + onOp(op) + " couldn't reach the broker." },
	callFailed: func(op, code, refusal string) string {
		return "The last call" + onOp(op) + " failed (" + code + suffix(refusal) + ")."
	},
	personShared: "This shared connection holds a person's token, which reads their direct messages and posts as them; " +
		"the workspace doesn't allow that, so its calls and events are refused.",
	ownOrAllow: "Connect it as the person's own, or allow shared person accounts",
	kindUnknownShared: "This shared connection's account hasn't been probed for whether it is a person or a bot; " +
		"until it is known to be a bot it counts as a person's token, which the workspace doesn't allow shared, so " +
		"its calls and events are refused.",
}

// healthTexts holds the words per locale; a locale manifest.Locales lists without an entry gets English.
var healthTexts = map[string]*healthWords{"en": &healthEn}

// healthText is the words for a requested locale (a language tag, or ""): its language when kelso ships it, else
// English.
func healthText(locale string) *healthWords {
	if w, ok := healthTexts[policy.Locale(locale)]; ok {
		return w
	}
	return &healthEn
}
