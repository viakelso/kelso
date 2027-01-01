// Package appuse decides whether a credential may be used by somebody for something, given whose OAuth app made it and for
// whom a person agreed to it (docs/design/40). Broker and gateway share it, so that they can't disagree. It reads and stores
// nothing.
package appuse

import (
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/manifest"
)

// Mode is whether an install serves other people's workspaces.
type Mode string

// Modes. Any other value counts as Hosted, so that a missing or misspelt one never loosens.
const (
	Standalone Mode = "standalone" // somebody runs it for themself
	Hosted     Mode = "hosted"
)

// Reason says why a use isn't permitted. API answers carry it, so the names are a contract.
type Reason string

// Reasons.
const (
	Permitted Reason = ""

	NotAuthorizedForConsumer Reason = "not_authorized_for_consumer" // the person didn't agree to this consumer or use
	// ScopesNotAgreed: the service gave the credential more than its person agreed to for this consumer, and the use needs that or
	// doesn't say what it needs. Signing in again brings the same.
	ScopesNotAgreed         Reason = "scopes_not_agreed"
	SharedAppOutsideProduct Reason = "shared_app_outside_product" // the host hasn't permitted this use of the shared app
	AppOfAnotherProduct     Reason = "app_of_another_product"
	AppNotVerified          Reason = "app_not_verified"   // nobody knows the app, and no owner stated that it is their own
	OwnAppNotStated         Reason = "own_app_not_stated" // a history needs the owner's statement (39)
	AppNotAuthorized        Reason = "app_not_authorized" // the host hasn't turned histories on for the app (39)
	// OwnAppNotEnabled: on a hosted install the host hasn't opened this use to the organisations' own apps at the service.
	OwnAppNotEnabled Reason = "own_app_not_enabled"
	// OwnAppOutsideProduct: on a hosted install an outside product asks through an app that isn't its own. Nothing permits it yet.
	OwnAppOutsideProduct Reason = "own_app_outside_product"
)

// Kinds of a Consumer.
const (
	Kelso     = "kelso"     // kelso itself, for a person at its pages
	Programs  = "programs"  // a person's programs and agents
	Workspace = "workspace" // both of these: only in an Entry or a Permission, never who asks
	Product   = "product"
)

// Consumer is who uses a connection. The zero value isn't known, and neither is one of another form. A product without an ID
// is one that the host's list doesn't name.
type Consumer struct{ Kind, ID string }

// asks returns c if it is somebody who can ask, else the zero value.
func (c Consumer) asks() Consumer {
	if c.Kind == Product || c == (Consumer{Kind: Kelso}) || c == (Consumer{Kind: Programs}) {
		return c
	}
	return Consumer{}
}

// includes reports whether what holds for c holds for who.
func (c Consumer) includes(who Consumer) bool {
	return c == who && c != Consumer{} && c != Consumer{Kind: Product} ||
		c.Kind == Workspace && (who.Kind == Kelso || who.Kind == Programs)
}

// App is an OAuth app at a service, as the broker verified it.
type App struct {
	Service string
	Client  string // its client id
	ID      string // the service's own id of it
}

// is reports whether both are the same app. One known name in common is enough: a token can show either.
func (a App) is(b App) bool {
	return a.Service == b.Service && (a.Client != "" && a.Client == b.Client || a.ID != "" && a.ID == b.ID)
}

// comparable reports whether is can tell: an app of another service is another, one of the same only by a kind of name that
// both have.
func (a App) comparable(b App) bool {
	return a.Service != b.Service || a.Client != "" && b.Client != "" || a.ID != "" && b.ID != ""
}

// Entry is one consent of a credential.
type Entry struct {
	Consumer  Consumer // a workspace or a product
	Scopes    []string // nil when not known, as in Credential
	Withdrawn bool     // and nothing since was a new consent
	Earlier   bool     // not one of this credential's own: it says that its consumer withdrew, not for whom this one is
}

// Credential is what the broker recorded of one.
type Credential struct {
	App     App      // without a Service, or without both names, it isn't known
	Scopes  []string // nil when not known, empty when it has none
	Entries []Entry
	// Pasted says that somebody entered it: no sign-in made it. That is the workspace's consent to all that it can do, unless
	// an entry says that the workspace withdrew.
	Pasted bool
	Stated bool // an owner stated for it that the app is their own. That is nobody's consent
}

// Use is what is to be done. What is left out makes the answer stricter, except History.
type Use struct {
	Free    bool // the service doesn't tie it to the app: it isn't bound
	History bool // a long read
	OwnFree bool // no owner's statement is needed for an organisation's own use through its own app
	Sending bool // the route can only send mail
	// Made says that it was made already, while it was permitted, and what it brought is to be handed out. Then only whose
	// consent there is counts: what is refused now for another reason was nobody's withdrawal.
	Made    bool
	Cleared bool // it is certain that the service permits it to a person's own programs through a shared app
	// Scopes are the operation's alternatives (manifest.Op.Scopes). None are known of a raw request or an MCP tool.
	Scopes []string
}

// UseFor is the use of an operation with these scopes. history is what manifest.TiedHistory says of it: every other use isn't
// bound to its app yet (40 Turning a service on).
func UseFor(history string, scopes []string) Use {
	if history == "" {
		return Use{Free: true, Scopes: scopes}
	}
	return Use{History: true, OwnFree: history == manifest.OwnAppFree, Scopes: scopes}
}

// HostApp is an app of the host's list.
type HostApp struct {
	App
	Product string // whose it is; "" for a shared one
}

// Permission is what the host permits for one of its apps beyond the defaults.
type Permission struct {
	App      App
	Consumer Consumer
	History  bool // for histories, and for them alone
	Asked    bool // the product whose app it is asked for it
}

// Host is what the host's list says.
type Host struct {
	Read         bool      // the list was read, or there is none; without it no app counts as verified
	Apps         []HostApp // an app stands in it once
	Permissions  []Permission
	SendingFree  bool // sending alone isn't bound
	NoStatements bool // an owner can't state that an unknown app is their own
	// OwnHistories are the services at which the host opened histories to the organisations' own apps. Only a hosted install asks.
	OwnHistories []string
}

// Decide says whether who may use c for use. The workspace's policy is another question, and is asked first.
func Decide(c Credential, who Consumer, use Use, host Host, mode Mode) Reason {
	who = host.sure(who.asks())
	bound := !use.Free && !use.Made && (use.History || mode != Standalone && (!use.Sending || !host.SendingFree))
	if bound {
		// This comes before the entries, so that nobody is sent to sign in for something that is refused afterwards.
		if r := c.appPermits(who, use, host, mode); r != Permitted {
			return r
		}
	}
	// A withdrawal is meant in either mode, and whatever else the list says: a later consent ends it before it gets here.
	if c.withdrawn(who) {
		return NotAuthorizedForConsumer
	}
	if mode == Standalone {
		return Permitted // who runs kelso for themself decides about their own apps and needs no consents
	}
	if use.Made {
		if who != (Consumer{}) && c.others() && !slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Consumer.includes(who) }) {
			return NotAuthorizedForConsumer
		}
		return Permitted
	}
	return c.entriesPermit(who, use, bound, host)
}

// sure is who, or nobody known if the list wasn't read and may name it: its consent may be withdrawn.
func (h Host) sure(who Consumer) Consumer {
	if !h.Read && who == (Consumer{Kind: Product}) {
		return Consumer{}
	}
	return who
}

// withdrawn reports whether who withdrew, or for one that isn't known whether anybody did.
func (c Credential) withdrawn(who Consumer) bool {
	return slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Withdrawn && (who == Consumer{} || e.Consumer.includes(who)) })
}

// appPermits says what whose app it is means for a bound use.
func (c Credential) appPermits(who Consumer, use Use, host Host, mode Mode) Reason {
	permitted := func(history, asked bool) bool {
		return slices.ContainsFunc(host.Permissions, func(p Permission) bool {
			return p.App.is(c.App) && p.Consumer.includes(who) && p.History == history && (p.Asked || !asked)
		})
	}
	app, whose := host.app(c.App)
	switch {
	case !host.Read:
		return AppNotVerified
	case whose != listed && use.History:
		return c.ownHistory(who, use, host, mode, whose)
	case whose == unknown:
		if !c.Stated || host.NoStatements {
			return AppNotVerified
		}
		return Permitted
	case whose == own:
		return Permitted
	case app.Product == "":
		open := who.Kind == Kelso || who.Kind == Programs && use.Cleared
		if mode != Standalone && !open && !permitted(false, false) {
			return SharedAppOutsideProduct
		}
	case who != Consumer{Kind: Product, ID: app.Product}:
		if use.History || !permitted(false, true) {
			return AppOfAnotherProduct
		}
		return Permitted
	}
	if use.History && !permitted(true, false) {
		return AppNotAuthorized
	}
	return Permitted
}

// ownHistory is appPermits for a history through an app that isn't in the host's list. What only the host can change comes first,
// so that nobody signs in or states something for nothing.
func (c Credential) ownHistory(who Consumer, use Use, host Host, mode Mode, whose ownership) Reason {
	stated := c.Stated && !host.NoStatements
	switch {
	case mode != Standalone && who.Kind == Product:
		return OwnAppOutsideProduct
	case mode != Standalone && !slices.Contains(host.OwnHistories, c.App.Service):
		return OwnAppNotEnabled
	case whose == unknown && !stated && (mode != Standalone || !use.OwnFree):
		return AppNotVerified
	case whose == own && !stated && !use.OwnFree:
		return OwnAppNotStated
	}
	return Permitted
}

// others reports whether the credential was made for named products and not for the workspace. Then nobody else may use it,
// whatever the service ties to its app.
func (c Credential) others() bool {
	workspace := func(e Entry) bool { return e.Consumer.Kind == Workspace && !e.Withdrawn }
	return slices.ContainsFunc(c.Entries, func(e Entry) bool { return !e.Earlier }) && !slices.ContainsFunc(c.Entries, workspace)
}

// entriesPermit says whether a person agreed. A use that isn't bound needs no entry of its consumer, unless the credential is
// others', but keeps to one that is there.
func (c Credential) entriesPermit(who Consumer, use Use, bound bool, host Host) Reason {
	if who == (Consumer{}) {
		// It can be any of them, so it gets no more than each has.
		if bound || c.others() {
			return NotAuthorizedForConsumer
		}
		for _, e := range c.Entries {
			if r := c.covers(e, use); r != Permitted {
				return r
			}
		}
		return Permitted
	}
	entry := func(of Consumer) *Entry {
		if i := slices.IndexFunc(c.Entries, func(e Entry) bool { return e.Consumer.includes(of) }); i >= 0 {
			return &c.Entries[i]
		}
		return nil
	}
	e := entry(who)
	if e == nil && !bound && !c.others() {
		return Permitted
	}
	switch _, whose := host.app(c.App); {
	case !bound:
	case whose == listed:
		if c.Pasted {
			return NotAuthorizedForConsumer // the workspace doesn't answer for the app of others by entering its token
		}
	case e == nil:
		// The workspace answers for its own app: its entry holds for whomever it lets use the connection. So does a token of
		// which no consent says for whom it is, if it was entered or its app was stated.
		if e = entry(Consumer{Kind: Kelso}); e == nil && !c.others() && (c.Pasted || whose == unknown) {
			return Permitted
		}
	}
	if e == nil {
		return NotAuthorizedForConsumer
	}
	return c.covers(*e, use)
}

// covers says whether use stays within e. The workspace's entry covers all that the credential can do, as for a pasted token:
// the connection is the workspace's, so there is nobody to protect from it. If the credential holds more than another entry,
// only an operation that says what it needs can be told.
func (c Credential) covers(e Entry, use Use) Reason {
	if e.Withdrawn {
		return NotAuthorizedForConsumer
	}
	if c.Scopes == nil && e.Scopes == nil || e.Consumer.Kind == Workspace {
		return Permitted
	}
	holds := func(alternatives ...string) bool {
		return e.Scopes != nil && len(alternatives) > 0 && manifest.Op{Scopes: alternatives}.HeldBy(e.Scopes)
	}
	switch {
	case c.Scopes != nil && holds(strings.ReplaceAll(strings.Join(c.Scopes, " "), ",", " ")), holds(use.Scopes...):
		return Permitted
	case c.Scopes != nil && e.Scopes != nil && (manifest.Op{Scopes: use.Scopes}).HeldBy(c.Scopes):
		return ScopesNotAgreed
	}
	return NotAuthorizedForConsumer
}

// Whose an app is, as far as the host's list tells.
type ownership int

const (
	unknown ownership = iota
	own               // the workspace's
	listed            // shared or a product's: HostApp says which
)

func (h Host) app(a App) (HostApp, ownership) {
	if a.Service == "" || a.Client == "" && a.ID == "" {
		return HostApp{}, unknown
	}
	if i := slices.IndexFunc(h.Apps, func(x HostApp) bool { return x.is(a) }); i >= 0 {
		return h.Apps[i], listed
	}
	if slices.ContainsFunc(h.Apps, func(x HostApp) bool { return !x.comparable(a) }) {
		return HostApp{}, unknown // it may be that one
	}
	return HostApp{}, own
}
