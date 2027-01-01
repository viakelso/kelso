package appuse

import (
	"testing"
	"viakelso.com/kelso/pkg/manifest"
)

var (
	kelso    = Consumer{Kind: Kelso}
	programs = Consumer{Kind: Programs}
	planner  = Consumer{Kind: Product, ID: "planner"}
	notes    = Consumer{Kind: Product, ID: "notes"}
	unlisted = Consumer{Kind: Product}
	nobody   = Consumer{}

	ownApp     = App{Service: "slack", Client: "own", ID: "A1"}
	sharedApp  = App{Service: "slack", Client: "shared", ID: "A2"}
	plannerApp = App{Service: "slack", Client: "planner", ID: "A3"}

	bound   = Use{Cleared: true}
	history = Use{History: true, Cleared: true}
	ownHost = Use{History: true, Cleared: true, OwnFree: true} // at a service that leaves it to an own app
)

func host(p ...Permission) Host {
	return Host{Read: true, Apps: []HostApp{{App: sharedApp}, {App: plannerApp, Product: "planner"}}, Permissions: p}
}

// signedIn is a credential of app that every one of these agreed to.
func signedIn(app App, by ...Consumer) Credential {
	c := Credential{App: app}
	for _, x := range by {
		if x.Kind != Product {
			x = Consumer{Kind: Workspace}
		}
		if x != unlisted && x != nobody {
			c.Entries = append(c.Entries, Entry{Consumer: x})
		}
	}
	return c
}

// The table of docs/design/40 "Permitted use", row by row, for consumers a person has agreed to.
func TestPermittedUse(t *testing.T) {
	allow := func(app App, who Consumer, history, asked bool) Permission {
		return Permission{App: app, Consumer: who, History: history, Asked: asked}
	}
	workspace := Consumer{Kind: Workspace}
	uncleared := Use{}
	opened := host()
	opened.OwnHistories = []string{"slack"}
	stated := func(c Credential) Credential { c.Stated = true; return c }
	for _, tc := range []struct {
		name string
		c    Credential
		who  Consumer
		use  Use
		host Host
		want Reason
	}{
		{"shared, kelso", signedIn(sharedApp, kelso), kelso, uncleared, host(), Permitted},
		{"shared, kelso, history", signedIn(sharedApp, kelso), kelso, history, host(), AppNotAuthorized},
		{"shared, kelso, history permitted", signedIn(sharedApp, kelso), kelso, history, host(allow(sharedApp, workspace, true, false)), Permitted},
		{"shared, programs", signedIn(sharedApp, programs), programs, bound, host(), Permitted},
		{"shared, programs, not cleared", signedIn(sharedApp, programs), programs, uncleared, host(), SharedAppOutsideProduct},
		{"shared, programs, cleared by the host", signedIn(sharedApp, programs), programs, uncleared, host(allow(sharedApp, programs, false, false)), Permitted},
		{"shared, programs, only history permitted", signedIn(sharedApp, programs), programs, uncleared, host(allow(sharedApp, programs, true, false)), SharedAppOutsideProduct},
		{"shared, a product", signedIn(sharedApp, planner), planner, bound, host(), SharedAppOutsideProduct},
		{"shared, a product, permitted", signedIn(sharedApp, planner), planner, bound, host(allow(sharedApp, planner, false, false)), Permitted},
		{"shared, a product, another permitted", signedIn(sharedApp, planner), planner, bound, host(allow(sharedApp, notes, false, false)), SharedAppOutsideProduct},
		{"shared, a product, history needs its own", signedIn(sharedApp, planner), planner, history, host(allow(sharedApp, planner, false, false)), AppNotAuthorized},
		{"shared, an unlisted product", signedIn(sharedApp, unlisted), unlisted, bound, host(allow(sharedApp, unlisted, false, false)), SharedAppOutsideProduct},
		{"a product's, itself", signedIn(plannerApp, planner), planner, bound, host(), Permitted},
		{"a product's, itself, history", signedIn(plannerApp, planner), planner, history, host(), AppNotAuthorized},
		{"a product's, itself, history permitted", signedIn(plannerApp, planner), planner, history, host(allow(plannerApp, planner, true, false)), Permitted},
		{"a product's, kelso", signedIn(plannerApp, kelso), kelso, bound, host(), AppOfAnotherProduct},
		{"a product's, another", signedIn(plannerApp, notes), notes, bound, host(), AppOfAnotherProduct},
		{"a product's, another, the product didn't ask", signedIn(plannerApp, notes), notes, bound, host(allow(plannerApp, notes, false, false)), AppOfAnotherProduct},
		{"a product's, another, permitted", signedIn(plannerApp, notes), notes, bound, host(allow(plannerApp, notes, false, true)), Permitted},
		{"a product's, another, history is never", signedIn(plannerApp, notes), notes, history,
			host(allow(plannerApp, notes, false, true), allow(plannerApp, notes, true, true)), AppOfAnotherProduct},
		{"own, a program", signedIn(ownApp, programs), programs, uncleared, host(), Permitted},
		{"own, an app the workspace granted", signedIn(ownApp, kelso), unlisted, bound, host(), Permitted},
		{"own, kelso, history", signedIn(ownApp, kelso), kelso, ownHost, host(), OwnAppNotEnabled},
		{"own, programs, history", signedIn(ownApp, programs), programs, ownHost, host(), OwnAppNotEnabled},
		{"own, kelso, history opened", signedIn(ownApp, kelso), kelso, ownHost, opened, Permitted},
		{"own, programs, history opened", signedIn(ownApp, programs), programs, ownHost, opened, Permitted},
		{"own, history opened at another service", signedIn(App{Service: "google", Client: "own"}, kelso), kelso, ownHost, opened, OwnAppNotEnabled},
		{"own, history opened, a statement needed", signedIn(ownApp, kelso), kelso, history, opened, OwnAppNotStated},
		{"own, history opened and stated", stated(signedIn(ownApp, kelso)), kelso, history, opened, Permitted},
		{"own, history stated, not opened", stated(signedIn(ownApp, kelso)), kelso, history, host(), OwnAppNotEnabled},
		{"own, a product, history", signedIn(ownApp, kelso, planner), planner, ownHost, opened, OwnAppOutsideProduct},
		{"own, a product, history stated", stated(signedIn(ownApp, kelso, planner)), planner, history, opened, OwnAppOutsideProduct},
		{"own, an unlisted product, history", signedIn(ownApp, kelso), unlisted, ownHost, opened, OwnAppOutsideProduct},
		{"own, a product, nothing lifts it", signedIn(ownApp, kelso, planner), planner, ownHost,
			Host{Read: true, OwnHistories: []string{"slack"}, Permissions: []Permission{allow(ownApp, planner, true, true)}}, OwnAppOutsideProduct},
		{"own, history opened, nobody known", signedIn(ownApp, kelso), nobody, ownHost, opened, NotAuthorizedForConsumer},
		{"shared, history isn't opened with the own ones", signedIn(sharedApp, kelso), kelso, ownHost, opened, AppNotAuthorized},
		{"unknown, history", Credential{App: App{Service: "slack"}, Pasted: true}, kelso, ownHost, opened, AppNotVerified},
		{"unknown, history not opened", Credential{App: App{Service: "slack"}, Pasted: true}, kelso, ownHost, host(), OwnAppNotEnabled},
		{"unknown, a product, history", Credential{App: App{Service: "slack"}, Pasted: true}, planner, ownHost, opened, OwnAppOutsideProduct},
		{"a shared app isn't own by a statement", stated(signedIn(sharedApp, planner)), planner, bound, host(), SharedAppOutsideProduct},
		{"one name of a shared app is enough", signedIn(App{Service: "slack", ID: "A2"}, planner), planner, bound, host(), SharedAppOutsideProduct},
		{"the same name at another service isn't", signedIn(App{Service: "google", ID: "A2"}, planner), planner, bound, host(), Permitted},
		{"unknown", Credential{Pasted: true}, kelso, bound, host(), AppNotVerified},
		{"unknown, stated", Credential{Stated: true}, kelso, bound, host(), Permitted},
		{"unknown, stated, history", Credential{App: App{Service: "slack"}, Stated: true}, kelso, history, opened, Permitted},
		{"unknown, stated, the host forbids it", Credential{Stated: true}, kelso, bound, Host{Read: true, NoStatements: true}, AppNotVerified},
		{"nobody known", signedIn(ownApp, kelso), nobody, bound, host(), NotAuthorizedForConsumer},
	} {
		if got := Decide(tc.c, tc.who, tc.use, tc.host, Hosted); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// What the host permits, or the workspace, is no person's consent.
func TestConsent(t *testing.T) {
	both := host(Permission{App: sharedApp, Consumer: planner}, Permission{App: sharedApp, Consumer: notes})
	withdrawn := func(app App, who Consumer) Credential {
		c := signedIn(app, who)
		c.Entries[0].Withdrawn = true
		return c
	}
	earlier := func(app App, who Consumer) Credential {
		c := withdrawn(app, who)
		c.Entries[0].Earlier = true
		return c
	}
	pasted := func(c Credential) Credential { c.Pasted = true; return c }
	free := both
	free.SendingFree = true
	sending := Use{Sending: true}
	for _, tc := range []struct {
		name string
		c    Credential
		who  Consumer
		use  Use
		host Host
		want Reason
	}{
		{"for another product", signedIn(sharedApp, planner), notes, bound, both, NotAuthorizedForConsumer},
		{"for a product, asked by kelso", signedIn(sharedApp, planner), kelso, bound, both, NotAuthorizedForConsumer},
		{"for the workspace, asked by a product", signedIn(sharedApp, kelso), planner, bound, both, NotAuthorizedForConsumer},
		{"none", signedIn(sharedApp), kelso, bound, both, NotAuthorizedForConsumer},
		{"none, own app", signedIn(ownApp), kelso, bound, both, NotAuthorizedForConsumer},
		{"none, own app, pasted", pasted(signedIn(ownApp)), kelso, bound, both, Permitted},
		{"none, shared app, pasted", pasted(signedIn(sharedApp)), kelso, bound, both, NotAuthorizedForConsumer},
		{"the workspace's by a paste, own app", pasted(signedIn(ownApp, kelso)), notes, bound, both, Permitted},
		{"the workspace's by a paste, shared app", pasted(signedIn(sharedApp, kelso)), kelso, bound, both, NotAuthorizedForConsumer},
		{"the workspace's by a paste, shared app, not bound", pasted(signedIn(sharedApp, kelso)), notes, Use{Free: true}, both, Permitted},
		{"none, not bound", signedIn(sharedApp), notes, Use{Free: true}, both, Permitted},
		{"none, unknown app, not bound", Credential{Pasted: true}, nobody, Use{Free: true, History: true}, both, Permitted},
		{"another's, not bound", signedIn(plannerApp, planner), notes, Use{Free: true}, both, NotAuthorizedForConsumer},
		{"another's, not bound, kelso", signedIn(ownApp, planner), kelso, Use{Free: true}, both, NotAuthorizedForConsumer},
		{"another's, not bound, an unlisted product", signedIn(ownApp, planner), unlisted, Use{Free: true}, both, NotAuthorizedForConsumer},
		{"another's, not bound, somebody who isn't known", signedIn(ownApp, planner), nobody, Use{Free: true}, both, NotAuthorizedForConsumer},
		{"another's, not bound, itself", signedIn(ownApp, planner), planner, Use{Free: true}, both, Permitted},
		{"another's and the workspace's, not bound", signedIn(ownApp, planner, kelso), notes, Use{Free: true}, both, Permitted},
		{"the workspace's, not bound, a product", signedIn(sharedApp, kelso), notes, Use{Free: true}, both, Permitted},
		{"withdrawn, not bound", withdrawn(sharedApp, planner), planner, Use{Free: true}, both, NotAuthorizedForConsumer},
		{"withdrawn, own app, pasted", pasted(withdrawn(ownApp, kelso)), programs, bound, both, NotAuthorizedForConsumer},
		{"withdrawn from the workspace, asked by its app", pasted(withdrawn(ownApp, kelso)), planner, bound, both, NotAuthorizedForConsumer},
		{"withdrawn, somebody who isn't known", withdrawn(sharedApp, planner), nobody, Use{Free: true}, both, NotAuthorizedForConsumer},
		{"withdrawn from another", withdrawn(sharedApp, planner), notes, Use{Free: true}, both, NotAuthorizedForConsumer},
		{"withdrawn from another before this credential", earlier(ownApp, planner), notes, Use{Free: true}, both, Permitted},
		{"withdrawn from another before this one, pasted", pasted(earlier(ownApp, planner)), kelso, bound, both, Permitted},
		{"withdrawn before this credential", earlier(ownApp, planner), planner, Use{Free: true}, both, NotAuthorizedForConsumer},
		{"withdrawn from the workspace, not bound, a product", withdrawn(ownApp, kelso), notes, Use{Free: true}, both, NotAuthorizedForConsumer},
		{"sending is bound", signedIn(sharedApp), notes, sending, both, NotAuthorizedForConsumer},
		{"sending, freed, a product", signedIn(sharedApp), notes, sending, free, Permitted},
		{"sending, freed, kelso", signedIn(sharedApp), kelso, sending, free, Permitted},
		{"sending, freed, another's", signedIn(sharedApp, planner), notes, sending, free, NotAuthorizedForConsumer},
		{"sending, freed, another's, kelso", signedIn(sharedApp, planner), kelso, sending, free, NotAuthorizedForConsumer},
		{"sending, freed, withdrawn", withdrawn(sharedApp, planner), planner, sending, free, NotAuthorizedForConsumer},
		{"more than sending", signedIn(sharedApp), notes, bound, free, NotAuthorizedForConsumer},
	} {
		if got := Decide(tc.c, tc.who, tc.use, tc.host, Hosted); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A withdrawal counts wherever it stands in the list, and beside whatever else the list says.
func TestWithdrawalCountsInAnyOrder(t *testing.T) {
	live, gone := Entry{Consumer: Consumer{Kind: Workspace}}, Entry{Consumer: Consumer{Kind: Workspace}, Withdrawn: true}
	for _, entries := range [][]Entry{{live, gone}, {gone, live}, {gone}} {
		for _, mode := range []Mode{Hosted, Standalone} {
			for _, who := range []Consumer{kelso, programs, nobody} {
				if got := Decide(Credential{Pasted: true, Entries: entries}, who, Use{Free: true}, host(), mode); got != NotAuthorizedForConsumer {
					t.Errorf("%+v, %+v, %s: %q", entries, who, mode, got)
				}
			}
		}
	}
}

// Whoever enters a token agrees to all that it can do, so the workspace's entry isn't measured by scopes. A product's still is.
func TestPastedTokenKeepsToNoScopes(t *testing.T) {
	c := Credential{Pasted: true, Scopes: []string{"repo"}, Entries: []Entry{{Consumer: Consumer{Kind: Workspace}}}}
	for _, who := range []Consumer{kelso, programs, notes, nobody} {
		if got := Decide(c, who, Use{Free: true}, host(), Hosted); got != Permitted {
			t.Errorf("%+v: %q", who, got)
		}
	}
	c.Entries = append(c.Entries, Entry{Consumer: planner, Scopes: []string{}})
	if got := Decide(c, planner, Use{Free: true}, host(), Hosted); got != ScopesNotAgreed {
		t.Errorf("a product's entry: %q", got)
	}
}

// An owner who states whose the app is agrees to nothing for anybody: a credential that a person gave to one product stays that
// product's.
func TestAStatementIsNoConsent(t *testing.T) {
	byClient := Host{Read: true, OwnHistories: []string{"slack"}, Apps: []HostApp{{App: App{Service: "slack", ID: "A2"}}}}
	held := []string{"mail.read", "calendar"}
	c := Credential{App: App{Service: "slack", Client: "one"}, Scopes: held, Stated: true,
		Entries: []Entry{{Consumer: planner, Scopes: []string{"mail.read"}}}}
	typed, raw := Use{Cleared: true, Scopes: []string{"mail.read"}}, bound
	if got := Decide(c, planner, typed, byClient, Hosted); got != Permitted {
		t.Errorf("the product itself: %q", got)
	}
	for _, pasted := range []bool{false, true} {
		c.Pasted = pasted
		for _, who := range []Consumer{notes, unlisted, kelso, programs, nobody} {
			for _, use := range []Use{typed, raw, {History: true}} {
				want := NotAuthorizedForConsumer
				if use.History && who.Kind == Product {
					want = OwnAppOutsideProduct
				}
				if got := Decide(c, who, use, byClient, Hosted); got != want {
					t.Errorf("%+v, %+v, pasted %v: %q", who, use, pasted, got)
				}
			}
		}
	}
	if got := Decide(c, planner, raw, byClient, Hosted); got != ScopesNotAgreed {
		t.Errorf("the product, more than it was given: %q", got)
	}
	c.Entries = []Entry{{Consumer: Consumer{Kind: Workspace}, Scopes: held}}
	for _, who := range []Consumer{notes, kelso, programs} {
		if got := Decide(c, who, raw, byClient, Hosted); got != Permitted {
			t.Errorf("%+v, the workspace's: %q", who, got)
		}
	}
}

// The workspace's own sign-in covers all that its credential can do, as its pasted token does: a scope that the service added,
// or named only at a renewal, refuses nobody whom the workspace lets use it.
func TestTheWorkspacesEntryCoversItsCredential(t *testing.T) {
	workspace := Consumer{Kind: Workspace}
	for name, asked := range map[string][]string{"a scope added": {"mcp:read"}, "not known at the sign-in": nil} {
		c := Credential{Scopes: []string{"mcp:read", "offline_access"}, Entries: []Entry{{Consumer: workspace, Scopes: asked}}}
		for _, who := range []Consumer{kelso, programs, notes, nobody} {
			for _, use := range []Use{{Free: true}, {Free: true, Scopes: []string{"offline_access"}}} {
				if got := Decide(c, who, use, host(), Hosted); got != Permitted {
					t.Errorf("%s, %+v, %+v: %q", name, who, use, got)
				}
			}
		}
		c.Entries[0].Withdrawn = true
		if got := Decide(c, kelso, Use{Free: true}, host(), Hosted); got != NotAuthorizedForConsumer {
			t.Errorf("%s, withdrawn: %q", name, got)
		}
	}
}

// An entry keeps to its own scopes when its credential holds more.
func TestEntryKeepsItsScopes(t *testing.T) {
	read, both := []string{"mail.read"}, []string{"mail.read", "calendar"}
	op := func(alternatives ...string) Use { return Use{Free: true, Scopes: alternatives} }
	for _, tc := range []struct {
		name              string
		credential, entry []string
		use               Use
		want              Reason
	}{
		{"an op within", both, read, op("mail.read"), Permitted},
		{"an op by its other alternative", both, read, op("calendar", "mail.read"), Permitted},
		{"an op outside", both, read, op("calendar"), ScopesNotAgreed},
		{"an op that needs both", both, read, op("mail.read calendar"), ScopesNotAgreed},
		{"an op that needs what nobody granted", both, read, op("files"), NotAuthorizedForConsumer},
		{"a raw request, or an op that declares none", both, read, op(), ScopesNotAgreed},
		{"a raw request, all held", both, []string{"calendar,mail.read"}, op(), Permitted},
		{"an op outside, all held", read, read, op("calendar"), Permitted},
		{"none known", nil, nil, op(), Permitted},
		{"the credential's not known", nil, read, op(), NotAuthorizedForConsumer},
		{"the entry's not known", both, nil, op("mail.read"), NotAuthorizedForConsumer},
		{"none granted", both, []string{}, op("mail.read"), ScopesNotAgreed},
	} {
		// The workspace has an entry with all of it, or nobody else could use it.
		c := Credential{App: sharedApp, Scopes: tc.credential, Entries: []Entry{{Consumer: planner, Scopes: tc.entry},
			{Consumer: Consumer{Kind: Workspace}, Scopes: tc.credential}}}
		for _, who := range []Consumer{planner, nobody} {
			if got := Decide(c, who, tc.use, host(), Hosted); got != tc.want {
				t.Errorf("%s, by %+v: %q, want %q", tc.name, who, got, tc.want)
			}
		}
	}
}

// A caller that leaves something out, or misspells it, gets no more than with it.
func TestMissingIsStricter(t *testing.T) {
	stated := signedIn(ownApp, kelso)
	stated.Stated = true
	withdrawn := Credential{App: ownApp, Entries: []Entry{{Consumer: Consumer{Kind: Workspace}, Withdrawn: true}}}
	for _, who := range []Consumer{{}, {Kind: "program"}, {Kind: "Programs"}, {Kind: Workspace}, {Kind: "Product", ID: "planner"},
		{ID: "planner"}, {Kind: Kelso, ID: "planner"}} {
		if got := Decide(signedIn(ownApp, kelso), who, bound, host(), Hosted); got != NotAuthorizedForConsumer {
			t.Errorf("%+v, bound: %q", who, got)
		}
		if got := Decide(withdrawn, who, Use{Free: true}, host(), Hosted); got != NotAuthorizedForConsumer {
			t.Errorf("%+v, withdrawn: %q", who, got)
		}
	}
	byClient := Host{Read: true, OwnHistories: []string{"slack"}, Apps: []HostApp{{App: App{Service: "slack", Client: "shared"}}}}
	unread := host()
	unread.Read = false
	// Only a list that was read says that a product isn't the one whose consent was withdrawn.
	gone := Credential{App: ownApp, Entries: []Entry{{Consumer: planner, Withdrawn: true}, {Consumer: Consumer{Kind: Workspace}}}}
	for h, want := range map[*Host]Reason{&unread: NotAuthorizedForConsumer, new(host()): Permitted} {
		if got := Decide(gone, Consumer{Kind: Product}, Use{Free: true}, *h, Hosted); got != want {
			t.Errorf("an unlisted product, list read %v: %q", h.Read, got)
		}
	}
	for _, tc := range []struct {
		name string
		c    Credential
		host Host
	}{
		{"an app without its service", signedIn(App{Client: "shared", ID: "A2"}, kelso), host()},
		{"a listed app that shows its other name", signedIn(App{Service: "slack", ID: "A2"}, kelso), byClient},
		{"a list that wasn't read", signedIn(ownApp, kelso), unread},
		{"a list that wasn't read, stated", stated, unread},
	} {
		if got := Decide(tc.c, kelso, bound, tc.host, Hosted); got != AppNotVerified {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
	if got := Decide(signedIn(App{Service: "google", ID: "G"}, kelso), kelso, bound, byClient, Hosted); got != Permitted {
		t.Errorf("another service's app is compared: %q", got)
	}
	if got := Decide(signedIn(sharedApp, planner), planner, Use{}, host(), Hosted); got != SharedAppOutsideProduct {
		t.Errorf("a use of which nothing is said: %q", got)
	}
}

// A service that leaves histories to an own app costs them no statement either, whoever they connect and also when the token
// doesn't name its app.
func TestStandaloneReadsHistoriesOfItsOwnApps(t *testing.T) {
	for name, c := range map[string]Credential{"own": signedIn(ownApp, kelso), "no consent": {App: ownApp}, "pasted": {App: App{Service: "slack"}, Pasted: true}} {
		for _, who := range []Consumer{kelso, programs, planner, unlisted, nobody} {
			if got := Decide(c, who, ownHost, host(), Standalone); got != Permitted {
				t.Errorf("%s, %+v: %q", name, who, got)
			}
		}
	}
	for app, want := range map[App]Reason{sharedApp: AppNotAuthorized, plannerApp: AppOfAnotherProduct} {
		if got := Decide(signedIn(app, kelso), kelso, ownHost, host(), Standalone); got != want {
			t.Errorf("%+v: %q, want %q", app, got, want)
		}
	}
}

// What a slot says of its app decides as the app itself does.
func TestSlotTellsWhoseAppItIs(t *testing.T) {
	use := UseFor(manifest.OwnAppFree, nil)
	for _, tc := range []struct {
		name string
		s    Slot
		who  string
		want Reason
	}{
		{"own", Slot{App: OwnApp}, Programs, OwnAppNotEnabled},
		{"own, opened", Slot{App: OwnApp, OwnHistories: true, Pasted: true}, Programs, Permitted},
		{"own, opened, an app", Slot{App: OwnApp, OwnHistories: true, Pasted: true}, "app_planner", OwnAppOutsideProduct},
		{"own, standalone, an app", Slot{App: OwnApp, Mode: Standalone}, "app_planner", Permitted},
		{"not said", Slot{OwnHistories: true, Pasted: true}, Kelso, AppNotVerified},
		{"another value", Slot{App: "mine", OwnHistories: true, Pasted: true}, Kelso, AppNotVerified},
		{"not said, standalone", Slot{Mode: Standalone}, Kelso, Permitted},
		{"shared", Slot{App: SharedApp, OwnHistories: true}, Kelso, AppNotAuthorized},
		{"shared, standalone", Slot{App: SharedApp, Mode: Standalone}, Kelso, AppNotAuthorized},
		{"the sole product's", Slot{App: SoleApp, Caller: CallerSole}, "", AppNotAuthorized},
		{"another product's", Slot{App: OtherApp, OwnHistories: true}, Kelso, AppOfAnotherProduct},
	} {
		if tc.s.Caller == "" {
			tc.s.Caller = CallerNamed
		}
		if got := tc.s.Decide(tc.who, use); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if got := tc.s.Decide(tc.who, UseFor("", nil)); got != Permitted {
			t.Errorf("%s, a use that isn't tied: %q", tc.name, got)
		}
	}
}

// Somebody who hosts for themself is refused nothing by any of this, except a history that the service ties to the app, and
// what was withdrawn. A mode that is missing or misspelt is no such install.
func TestStandaloneRefusesNothingElse(t *testing.T) {
	refused := []Credential{{Pasted: true}, signedIn(sharedApp), signedIn(plannerApp, planner)}
	for _, c := range refused {
		if got := Decide(c, notes, bound, host(), Standalone); got != Permitted {
			t.Errorf("%+v: %q", c, got)
		}
		for _, m := range []Mode{Hosted, "", "Standalone"} {
			if Decide(c, notes, bound, host(), m) == Permitted {
				t.Errorf("mode %q permits %+v", m, c)
			}
		}
		if Decide(c, notes, history, host(), Standalone) == Permitted {
			t.Errorf("a history is permitted: %+v", c)
		}
	}
	if got := Decide(Credential{App: ownApp, Stated: true}, kelso, history, host(), Standalone); got != Permitted {
		t.Errorf("a history of an own app, stated: %q", got)
	}
	withdrawn := Credential{App: sharedApp, Entries: []Entry{{Consumer: notes, Withdrawn: true}}}
	for who, want := range map[Consumer]Reason{notes: NotAuthorizedForConsumer, nobody: NotAuthorizedForConsumer, planner: Permitted, kelso: Permitted} {
		for _, use := range []Use{bound, {Free: true}} {
			if got := Decide(withdrawn, who, use, host(), Standalone); got != want {
				t.Errorf("withdrawn, by %+v: %q, want %q", who, got, want)
			}
		}
	}
	withdrawn.App, withdrawn.Stated = ownApp, true
	if got := Decide(withdrawn, notes, history, host(), Standalone); got != NotAuthorizedForConsumer {
		t.Errorf("a history, withdrawn: %q", got)
	}
}

// No owner statement is needed for free own use, but hosted use still needs the operator to open it.
func TestFreeOwnHistoryStillNeedsTheHost(t *testing.T) {
	c := signedIn(ownApp, kelso)
	for mode, want := range map[Mode]Reason{Standalone: Permitted, Hosted: OwnAppNotEnabled} {
		if got := Decide(c, kelso, UseFor(manifest.OwnAppFree, nil), host(), mode); got != want {
			t.Errorf("%s: %q, want %q", mode, got, want)
		}
	}
}
