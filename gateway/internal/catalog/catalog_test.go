package catalog_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/linear"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

type conns []catalog.Connection

func (c conns) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) { return c, nil }
func (c conns) Get(_ context.Context, _ core.WorkspaceID, x string) (catalog.Connection, error) {
	for _, k := range c {
		if string(k.Ref.ID) == x || k.Ref.Label == x {
			return k, nil
		}
	}
	return catalog.Connection{}, kelso.New(problem.NotFound, "")
}

func registry(t *testing.T) *catalog.Registry { return registryWith(t, nil) }

// registryWith sets ops' actors in the github manifest, which declares none.
func registryWith(t *testing.T, actors map[string][]string) *catalog.Registry {
	return registryKind(t, actors, false)
}

// registryKind is registryWith, with an account kind in the identity probe when kinds is set (as Slack's).
func registryKind(t *testing.T, actors map[string][]string, kinds bool) *catalog.Registry {
	t.Helper()
	var k *manifest.AccountKind
	if kinds {
		k = &manifest.AccountKind{BotWhen: "/type"}
	}
	return registryAccountKind(t, actors, k)
}

// registryAccountKind is registryWith with the identity probe's account kind set to kind.
func registryAccountKind(t *testing.T, actors map[string][]string, kind *manifest.AccountKind) *catalog.Registry {
	t.Helper()
	return registryEdit(t, func(m *manifest.Manifest) {
		for i := range m.Ops {
			m.Ops[i].Actors = actors[m.Ops[i].ID]
		}
		m.Account.Kind = kind
	})
}

// registryEdit is the github connector's registry with its manifest changed by edit.
func registryEdit(t *testing.T, edit func(*manifest.Manifest)) *catalog.Registry {
	t.Helper()
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	edit(&m)
	r, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func conn(id, label, scope, owner, status string) catalog.Connection {
	return catalog.Connection{Ref: core.ConnectionRef{ID: core.ConnectionID(id), Label: label, Connector: "github",
		Scope: scope, Owner: core.UserID(owner)}, Major: 1, Status: status}
}

func TestResolveVisibility(t *testing.T) {
	c := catalog.New(registry(t), conns{
		conn("con_shared", "shared", "shared", "", catalog.StatusActive),
		conn("con_mine", "mine", "personal", "usr_a", catalog.StatusActive),
		conn("con_theirs", "theirs", "personal", "usr_b", catalog.StatusActive),
		conn("con_pending", "pending", "shared", "", catalog.StatusPending),
		conn("con_off", "off", "shared", "", catalog.StatusDisabled),
		conn("con_gone", "gone", "shared", "", catalog.StatusRemoved),
	}, nil)
	user := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	agent := core.Principal{Workspace: "wsp_x", ID: "agt_1", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a", "agt_1"}},
		Constraints: core.Constraints{Connections: []string{"con_shared"}, Ops: []string{"github.repo.*"}}}
	cases := []struct {
		name string
		p    core.Principal
		con  string
		op   string
		want problem.Code
	}{
		{"shared by label", user, "shared", "github.repo.get", ""},
		{"shared by id", user, "con_shared", "github.repo.get", ""},
		{"own personal", user, "mine", "github.repo.get", ""},
		{"someone else's personal", user, "theirs", "github.repo.get", problem.NotFound},
		{"pending", user, "pending", "github.repo.get", problem.ConnectionPending},
		{"disabled", user, "off", "github.repo.get", problem.SourceForbidden},
		{"removed", user, "gone", "github.repo.get", problem.NotFound},
		{"unknown connection", user, "nope", "github.repo.get", problem.NotFound},
		{"unknown op", user, "shared", "github.repo.nope", problem.NotFound},
		{"agent inside its constraints", agent, "shared", "github.repo.get", ""},
		{"agent outside its connections", agent, "mine", "github.repo.get", problem.NotFound},
		{"agent outside its ops", agent, "shared", "github.issue.get", problem.NotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			def, op, err := c.Resolve(context.Background(), tc.p, tc.con, tc.op, 0)
			if tc.want == "" {
				if err != nil || op == nil || def.Op.ID != tc.op || def.Connection.ID == "" {
					t.Fatalf("def %+v err %v", def, err)
				}
				return
			}
			if kelso.CodeOf(err) != tc.want {
				t.Fatalf("err %v, want %s", err, tc.want)
			}
		})
	}
}

func TestOpsListsOnlyVisibleActiveConnections(t *testing.T) {
	c := catalog.New(registry(t), conns{
		conn("con_shared", "shared", "shared", "", catalog.StatusActive),
		conn("con_theirs", "theirs", "personal", "usr_b", catalog.StatusActive),
		conn("con_pending", "pending", "shared", "", catalog.StatusPending),
	}, nil)
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}},
		Constraints: core.Constraints{Ops: []string{"github.repo.get"}}}
	ops, err := c.Ops(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 1 || ops[0].Op.ID != "github.repo.get" || ops[0].Connection.Label != "shared" || ops[0].Hash == "" {
		t.Fatalf("ops %+v", ops)
	}
}

func TestRegistryRefusesAMismatchedManifest(t *testing.T) {
	mf, _ := manifests.Get("github", 1)
	m, _ := manifest.Decode(mf.JSON)
	m.Ops = m.Ops[:len(m.Ops)-1]
	if _, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: m}); err == nil {
		t.Fatal("a Go op without a manifest entry was registered")
	}
}

// kelso's own connector id and op prefix are reserved: no installed connector may claim them, whatever its manifest
// says.
func TestRegistryReservesKelso(t *testing.T) {
	mf, _ := manifests.Get("github", 1)
	m, _ := manifest.Decode(mf.JSON)
	c := github.Connector()
	c.ID, m.ID = manifest.ReservedID, manifest.ReservedID
	if _, err := catalog.NewRegistry(catalog.Source{Connector: c, Manifest: m}); err == nil {
		t.Fatal("a connector registered as kelso")
	}
	m, _ = manifest.Decode(mf.JSON)
	m.Ops[0].ID = core.InternalOpPrefix + "content.release"
	if _, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: m}); err == nil {
		t.Fatal("a connector registered a kelso.* op")
	}
}

func TestParseOpRef(t *testing.T) {
	for in, want := range map[string]struct {
		id string
		v  int
		ok bool
	}{"github.repo.get": {"github.repo.get", 0, true}, "github.repo.get@2": {"github.repo.get", 2, true},
		"github.repo.get@0": {ok: false}, "@1": {ok: false}, "x@y": {ok: false}, "": {ok: false}} {
		id, v, err := catalog.ParseOpRef(in)
		if (err == nil) != want.ok || (want.ok && (id != want.id || v != want.v)) {
			t.Errorf("%q: %q %d %v", in, id, v, err)
		}
	}
}

// OpCategories covers every connection, pending or someone else's too, with every op's categories.
func TestOpCategoriesCoversEveryConnection(t *testing.T) {
	c := catalog.New(registry(t), conns{
		conn("con_theirs", "theirs", "personal", "usr_b", catalog.StatusActive),
		conn("con_pending", "pending", "shared", "", catalog.StatusPending),
	}, nil)
	ix, err := c.OpCategories(context.Background(), "wsp_x")
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"con_theirs", "con_pending"} {
		if got := ix[label]["github.repo.delete"]; !slices.Contains(got, manifest.CategoryHighRisk) {
			t.Fatalf("%s github.repo.delete: %v", label, got)
		}
		if got := ix[label]["github.search.issues"]; !slices.Equal(got, []string{manifest.CategoryRead}) {
			t.Fatalf("%s github.search.issues: %v", label, got)
		}
		if got := ix[label][core.OpsExplicit]; !slices.Contains(got, "github.search.issues") || slices.Contains(got, "github.repo.delete") {
			t.Fatalf("%s: explicit ops %v", label, got)
		}
	}
}

// An op for a person isn't listed on a bot's connection and resolving it there is actor_mismatch; an account of
// unknown kind counts as a person.
func TestOpActors(t *testing.T) {
	bot, person, unknown := conn("con_bot", "bot", "shared", "", catalog.StatusActive),
		conn("con_me", "me", "shared", "", catalog.StatusActive), conn("con_old", "old", "shared", "", catalog.StatusActive)
	bot.AccountKind, person.AccountKind = manifest.ActorBot, manifest.ActorPerson
	person.SharedPersonAllowed = true // shared, as the workspace allows (TestPersonTokenShared)
	c := catalog.New(registryWith(t, map[string][]string{"github.repo.get": {manifest.ActorPerson},
		"github.issue.get": {manifest.ActorBot}}), conns{bot, person, unknown}, nil)
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}},
		Constraints: core.Constraints{Ops: []string{"github.repo.get", "github.issue.get"}}}
	ops, err := c.Ops(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, o := range ops {
		got = append(got, o.Connection.Label+" "+o.Op.ID)
	}
	slices.Sort(got)
	if want := []string{"bot github.issue.get", "me github.repo.get", "old github.repo.get"}; !slices.Equal(got, want) {
		t.Fatalf("ops %v, want %v", got, want)
	}
	for _, tc := range []struct{ con, op string }{{"bot", "github.repo.get"}, {"me", "github.issue.get"}, {"old", "github.issue.get"}} {
		if _, _, err := c.Resolve(context.Background(), p, tc.con, tc.op, 0); kelso.CodeOf(err) != problem.ActorMismatch {
			t.Errorf("%s on %s: %v", tc.op, tc.con, err)
		}
	}
	if _, _, err := c.Resolve(context.Background(), p, "old", "github.repo.get", 0); err != nil {
		t.Fatal(err)
	}
}

// An op outside the scopes a sign-in was granted isn't offered on its connection, doesn't count it as an account, and is
// refused by name before any grant is signed. Where the scopes aren't known, or the op declares none, nothing changes.
func TestOpScopes(t *testing.T) {
	reads, writes, comma, pasted := conn("con_reads", "reads", "shared", "", catalog.StatusActive),
		conn("con_writes", "writes", "shared", "", catalog.StatusActive), conn("con_comma", "comma", "shared", "", catalog.StatusActive),
		conn("con_pasted", "pasted", "shared", "", catalog.StatusActive)
	reads.Scopes, writes.Scopes, comma.Scopes = []string{"read"}, []string{"read", "write"}, []string{"read,write"}
	r := registryEdit(t, func(m *manifest.Manifest) {
		for i := range m.Ops {
			switch m.Ops[i].ID {
			case "github.issue.create":
				m.Ops[i].Scopes = []string{"admin", "read write"}
			case "github.issue.get":
				m.Ops[i].Scopes = []string{"read"}
			}
		}
	})
	c := catalog.New(r, conns{reads, writes, comma, pasted}, nil)
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}},
		Constraints: core.Constraints{Ops: []string{"github.repo.get", "github.issue.get", "github.issue.create"}}}
	ops, err := c.Ops(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, o := range ops {
		if o.Op.ID == "github.issue.create" {
			got = append(got, o.Connection.Label)
		}
	}
	slices.Sort(got)
	if want := []string{"comma", "pasted", "writes"}; !slices.Equal(got, want) {
		t.Errorf("the write is offered on %v, want %v", got, want)
	}
	if n := len(ops) - len(got); n != 8 {
		t.Errorf("%d other ops offered, want the two reads on each of 4 connections", n)
	}
	_, _, err = c.Resolve(context.Background(), p, "reads", "github.issue.create", 0)
	if kelso.CodeOf(err) != problem.ActorMismatch || !strings.Contains(err.Error(), "admin or read write") {
		t.Errorf("by name: %v", err)
	}
	if fit, _ := c.Fit(context.Background(), p, reads, "github.issue.create", 0); fit != catalog.FitWrongActor {
		t.Errorf("fit %v", fit)
	}
	if err := c.Refusal(reads, "github.issue.create", 0); kelso.CodeOf(err) != problem.ActorMismatch {
		t.Errorf("refusal %v", err)
	}
	for _, label := range []string{"writes", "comma", "pasted"} {
		if _, _, err := c.Resolve(context.Background(), p, label, "github.issue.create", 0); err != nil {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// A call speaks as a person when the connector tells people from bots and the account isn't a bot; a connector
// that doesn't tell them apart never does ("Send as you" applies only to the first).
func TestAsPerson(t *testing.T) {
	bot, person, unknown := conn("con_bot", "bot", "shared", "", catalog.StatusActive),
		conn("con_me", "me", "shared", "", catalog.StatusActive), conn("con_old", "old", "shared", "", catalog.StatusActive)
	bot.AccountKind, person.AccountKind = manifest.ActorBot, manifest.ActorPerson
	person.SharedPersonAllowed, unknown.SharedPersonAllowed = true, true // shared, as the workspace allows (TestPersonTokenShared)
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	for _, kinds := range []bool{true, false} {
		c := catalog.New(registryKind(t, nil, kinds), conns{bot, person, unknown}, nil)
		for label, want := range map[string]bool{"bot": false, "me": kinds, "old": kinds} {
			def, _, err := c.Resolve(context.Background(), p, label, "github.repo.get", 0)
			if err != nil {
				t.Fatal(err)
			}
			if def.Connection.AsPerson != want {
				t.Errorf("kinds %v, %s: as person %v", kinds, label, def.Connection.AsPerson)
			}
			ix, err := c.OpCategories(context.Background(), "wsp_x")
			if err != nil {
				t.Fatal(err)
			}
			if _, says := ix[string(def.Connection.ID)][core.OpsAsPerson]; says != want {
				t.Errorf("kinds %v, %s: the op index says as person %v", kinds, label, says)
			}
		}
	}
}

// A connector whose accounts are all of one kind (account.kind.constant, Telegram's bots) makes every connection
// that kind, whatever its stored probe says: one probed before the manifest declared the kind has none stored and
// still never speaks as a person, and an op only a person runs is refused on it.
func TestConstantKind(t *testing.T) {
	stored, unknown := conn("con_me", "me", "shared", "", catalog.StatusActive), conn("con_old", "old", "shared", "", catalog.StatusActive)
	stored.AccountKind = manifest.ActorPerson
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	r := registryAccountKind(t, map[string][]string{"github.issue.get": {manifest.ActorPerson}},
		&manifest.AccountKind{Constant: manifest.ActorBot})
	c := catalog.New(r, conns{stored, unknown}, nil)
	for _, label := range []string{"me", "old"} {
		def, _, err := c.Resolve(context.Background(), p, label, "github.repo.get", 0)
		if err != nil {
			t.Fatal(err)
		}
		if def.Connection.AsPerson || def.Connection.AccountKind != manifest.ActorBot {
			t.Errorf("%s: as person %v, kind %q", label, def.Connection.AsPerson, def.Connection.AccountKind)
		}
		if _, _, err := c.Resolve(context.Background(), p, label, "github.issue.get", 0); kelso.CodeOf(err) != problem.ActorMismatch {
			t.Errorf("%s: a person's op on a bot: %v", label, err)
		}
	}
	accts, err := c.Accounts(context.Background(), p, "github")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range accts {
		if a.AccountKind != manifest.ActorBot {
			t.Errorf("account %s: kind %q", a.Ref.Label, a.AccountKind)
		}
	}
}

// A shared connection whose account is a person is refused (person_token_shared) for every op unless the
// workspace allows shared person accounts; the person's own (personal) connection and a bot's are not. It fails
// closed: where the connector tells persons from bots, an account of unknown kind (not probed yet, or a changed
// account whose kind hasn't arrived) is refused as a person; a connector that declares no kinds refuses only an
// account stored as a person
// (06 Identity probe).
func TestPersonTokenShared(t *testing.T) {
	shared, own, bot, unknown := conn("con_s", "team", "shared", "", catalog.StatusActive),
		conn("con_p", "mine", "personal", "usr_a", catalog.StatusActive),
		conn("con_b", "bot", "shared", "", catalog.StatusActive), conn("con_u", "old", "shared", "", catalog.StatusActive)
	shared.AccountKind, own.AccountKind, bot.AccountKind = manifest.ActorPerson, manifest.ActorPerson, manifest.ActorBot
	fresh := conn("con_f", "fresh", "shared", "", catalog.StatusActive) // no credential yet: no account, no kind
	unknown.AccountID, fresh.AccountID = "T1:U1", ""
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	for _, kinds := range []bool{true, false} {
		for _, allowed := range []bool{false, true} {
			cs := conns{shared, own, bot, unknown, fresh}
			for i := range cs {
				cs[i].SharedPersonAllowed = allowed
			}
			c := catalog.New(registryKind(t, nil, kinds), cs, nil)
			// The catalog lists no op on a refused connection, and Fit says it is refused.
			defs, err := c.Ops(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			listed := map[string]bool{}
			for _, d := range defs {
				listed[d.Connection.Label] = true
			}
			for label, refused := range map[string]bool{"team": !allowed, "mine": false, "bot": false, "old": kinds && !allowed, "fresh": false} {
				_, _, err := c.Resolve(context.Background(), p, label, "github.repo.get", 0)
				if got := kelso.CodeOf(err) == problem.PersonTokenShared; got != refused || (!refused && err != nil) {
					t.Errorf("kinds %v, allowed %v, %s: %v", kinds, allowed, label, err)
				}
				if listed[label] == refused {
					t.Errorf("kinds %v, allowed %v, %s: listed %v", kinds, allowed, label, listed[label])
				}
				i := slices.IndexFunc(cs, func(k catalog.Connection) bool { return k.Ref.Label == label })
				if fit, _ := c.Fit(context.Background(), p, cs[i], "github.repo.get", 0); (fit == catalog.FitRefused) != refused {
					t.Errorf("kinds %v, allowed %v, %s: fit %v", kinds, allowed, label, fit)
				}
			}
		}
	}
	for _, tc := range []struct {
		scope         string
		kinds, pinned bool
		kind          string
		allow         bool
		want          bool
	}{
		{"shared", true, true, manifest.ActorPerson, false, true},
		{"shared", true, true, "", false, true},   // a pinned account of unknown kind counts as a person
		{"shared", true, false, "", false, false}, // no account yet: no token to refuse
		{"shared", true, true, manifest.ActorBot, false, false},
		{"shared", true, true, manifest.ActorPerson, true, false},
		{"shared", false, true, "", false, false},
		{"shared", false, true, manifest.ActorPerson, false, true}, // a stored person counts whatever the manifest says
		{"personal", true, true, manifest.ActorPerson, false, false},
		{"personal", true, true, "", false, false},
	} {
		if got := catalog.PersonShared(tc.scope, tc.kinds, tc.pinned, tc.kind, tc.allow); got != tc.want {
			t.Errorf("PersonShared%+v = %v", tc, got)
		}
	}
}

// An upload op's definition counts its routes, one grant each when it is held (UP); other ops count none.
func TestUploadOpRoutes(t *testing.T) {
	mf, err := manifests.Get("slack", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	r, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	con := catalog.Connection{Ref: core.ConnectionRef{ID: "con_s", Label: "slack", Connector: "slack", Scope: "shared"},
		Major: 1, Status: catalog.StatusActive}
	c := catalog.New(r, conns{con}, nil)
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	def, _, err := c.Resolve(context.Background(), p, "slack", "slack.file.upload", 0)
	if err != nil {
		t.Fatal(err)
	}
	if def.Op.Transfer != core.TransferUpload || def.Routes != 3 {
		t.Fatalf("slack.file.upload: transfer %q, routes %d", def.Op.Transfer, def.Routes)
	}
	def, _, err = c.Resolve(context.Background(), p, "slack", "slack.message.post", 0)
	if err != nil {
		t.Fatal(err)
	}
	if def.Routes != 0 {
		t.Fatalf("slack.message.post: routes %d", def.Routes)
	}
}

// A mail write's definition counts the verbs it declares, one grant each when it is held: an approved send covers
// its submission, the imap.list that finds the sent folder and the append of the sent copy; a draft send also the
// expunge of the draft. Reads count none.
func TestMailOpRoutes(t *testing.T) {
	mf, err := manifests.Get("mail", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	r, err := catalog.NewRegistry(catalog.Source{Connector: mailc.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	con := catalog.Connection{Ref: core.ConnectionRef{ID: "con_m", Label: "mail", Connector: "mail", Scope: "shared"},
		Major: 1, Status: catalog.StatusActive}
	c := catalog.New(r, conns{con}, nil)
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	for op, want := range map[string]int{
		"mail.message.send": 3, "mail.draft.send": 4, "mail.draft.create": 2, "mail.draft.update": 3,
		"mail.draft.delete": 1, "mail.message.trash": 2, "mail.message.untrash": 2, "mail.message.move": 1,
		"mail.message.flags.update": 1, "mail.message.list": 0, "mail.draft.raw.get": 0,
	} {
		def, _, err := c.Resolve(context.Background(), p, "mail", op, 0)
		if err != nil {
			t.Fatal(err)
		}
		if def.Routes != want {
			t.Errorf("%s: routes %d, want %d", op, def.Routes, want)
		}
	}
}

// A GraphQL upload counts each document of its route as a write: Linear's file upload asks for an upload URL
// and attaches the file (two of its route's three documents), and puts the bytes on the storage route.
func TestUploadOpRoutesCountDocuments(t *testing.T) {
	mf, err := manifests.Get("linear", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	r, err := catalog.NewRegistry(catalog.Source{Connector: linear.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	con := catalog.Connection{Ref: core.ConnectionRef{ID: "con_l", Label: "linear", Connector: "linear", Scope: "shared"},
		Major: 1, Status: catalog.StatusActive}
	c := catalog.New(r, conns{con}, nil)
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	def, _, err := c.Resolve(context.Background(), p, "linear", "linear.file.upload", 0)
	if err != nil {
		t.Fatal(err)
	}
	if def.Op.Transfer != core.TransferUpload || def.Routes != 4 {
		t.Fatalf("linear.file.upload: transfer %q, routes %d, want 4 (3 documents and the storage PUT)", def.Op.Transfer, def.Routes)
	}
}

// A tool call on an MCP server that acts only as a person (manifest mcp.actor person: Slack's, which takes user
// tokens only) speaks as a person whatever the connection's own account is: on a bot's connection too, "Send as
// you" applies to it, and a shared connection is refused for it (person_token_shared) unless the workspace allows
// shared person accounts. The connection's raw requests keep the account's kind.
func TestMCPActorPerson(t *testing.T) {
	mf, err := manifests.Get("slack", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	if !m.MCPAsPerson() {
		t.Fatal("the slack manifest's MCP server acts as a person")
	}
	r, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	for _, allowed := range []bool{false, true} {
		con := catalog.Connection{Ref: core.ConnectionRef{ID: "con_s", Label: "slack", Connector: "slack", Scope: "shared"},
			Major: 1, Status: catalog.StatusActive, AccountID: "T1:B1", AccountKind: manifest.ActorBot, SharedPersonAllowed: allowed}
		if !allowed {
			// Before the connection has an account of its own, too.
			fresh := con
			fresh.AccountID, fresh.AccountKind = "", ""
			if _, err := catalog.New(r, conns{fresh}, nil).RawConnection(context.Background(), p, "slack", manifest.ToolOp); kelso.CodeOf(err) != problem.PersonTokenShared {
				t.Fatalf("a tool call on a shared connection without an account: %v", err)
			}
		}
		c := catalog.New(r, conns{con}, nil)
		raw, err := c.RawConnection(context.Background(), p, "slack", "http.raw")
		if err != nil || raw.AsPerson || raw.AccountKind != manifest.ActorBot {
			t.Fatalf("raw: %v, as person %v, kind %q", err, raw.AsPerson, raw.AccountKind)
		}
		tool, err := c.RawConnection(context.Background(), p, "slack", manifest.ToolOp)
		switch {
		case !allowed && kelso.CodeOf(err) != problem.PersonTokenShared:
			t.Fatalf("a tool call on a shared connection: %v", err)
		case allowed && (err != nil || !tool.AsPerson || tool.AccountKind != manifest.ActorPerson):
			t.Fatalf("a tool call: %v, as person %v, kind %q", err, tool.AsPerson, tool.AccountKind)
		}
	}
}

// A renew op (manifest keep naming itself: slack.draft.renew) is the keeper's alone: no listing shows it, and no call
// resolves it but a renewal's (core.WithRenewal, set only by pipeline.Renew), whoever the principal; the other draft
// ops are listed and resolve as ever.
func TestRenewOpKeeperOnly(t *testing.T) {
	mf, err := manifests.Get("slack", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	r, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	con := catalog.Connection{Ref: core.ConnectionRef{ID: "con_s", Label: "slack", Connector: "slack", Scope: "shared"},
		Major: 1, Status: catalog.StatusActive}
	c := catalog.New(r, conns{con}, nil)
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	ctx := context.Background()
	ops, err := c.Ops(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	var drafts []string
	for _, d := range ops {
		if strings.HasPrefix(d.Op.ID, "slack.draft.") {
			drafts = append(drafts, d.Op.ID)
		}
	}
	if want := []string{"slack.draft.create", "slack.draft.delete", "slack.draft.get", "slack.draft.list", "slack.draft.send"}; !slices.Equal(drafts, want) {
		t.Fatalf("draft ops listed %v, want %v", drafts, want)
	}
	if _, _, err := c.Resolve(ctx, p, "slack", "slack.draft.renew", 0); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("resolving the renew op for a call: %v", err)
	}
	if fit, _ := c.Fit(ctx, p, con, "slack.draft.renew", 0); fit != catalog.FitNone {
		t.Fatalf("the renew op fits a call: %v", fit)
	}
	if _, op, err := c.Resolve(core.WithRenewal(ctx), p, "slack", "slack.draft.renew", 0); err != nil || op == nil {
		t.Fatalf("resolving the renew op for a renewal: %v", err)
	}
	if _, _, err := c.Resolve(ctx, p, "slack", "slack.draft.create", 0); err != nil {
		t.Fatalf("resolving slack.draft.create: %v", err)
	}
	// The end op (keep.end: slack.draft.discard) resolves only while the gateway ends what it kept (core.WithEnding, set
	// only by pipeline.End): not for a call, nor for a renewal. Then the connection has ended: it is disabled or removed,
	// and its owner may have left. No other op resolves there.
	for name, x := range map[string]context.Context{"a call": ctx, "a renewal": core.WithRenewal(ctx)} {
		if _, _, err := c.Resolve(x, p, "slack", "slack.draft.discard", 0); kelso.CodeOf(err) != problem.NotFound {
			t.Fatalf("resolving the end op for %s: %v", name, err)
		}
	}
	keeper := core.Principal{Workspace: "wsp_x", ID: "svc_keeper", Chain: core.Chain{IDs: []core.PrincipalID{"usr_gone", "svc_keeper"}}}
	for _, status := range []string{catalog.StatusDisabled, catalog.StatusRemoved} {
		con := con
		con.Status, con.Ref.Scope, con.Ref.Owner = status, "personal", "usr_gone"
		c := catalog.New(r, conns{con}, nil)
		if _, op, err := c.Resolve(core.WithEnding(ctx), keeper, "con_s", "slack.draft.discard", 0); err != nil || op == nil {
			t.Fatalf("resolving the end op on a connection that is %s: %v", status, err)
		}
		for _, op := range []string{"slack.draft.create", "slack.message.post", "slack.draft.delete"} {
			if _, _, err := c.Resolve(core.WithEnding(ctx), keeper, "con_s", op, 0); err == nil {
				t.Fatalf("%s resolves on a connection that is %s", op, status)
			}
		}
		if _, _, err := c.Resolve(ctx, keeper, "con_s", "slack.draft.discard", 0); err == nil {
			t.Fatalf("the end op resolves for a call on a connection that is %s", status)
		}
	}
}

// TestRawOff: with raw requests off for a connector, no raw REST or GraphQL request resolves on any of its
// connections, whichever way it is named, while its typed ops and its MCP tools do, and so do raw requests to other
// connectors. A connection the caller can't see stays not_found: the refusal names no connection.
func TestRawOff(t *testing.T) {
	ctx := context.Background()
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	list := conns{conn("con_a", "a", "shared", "", catalog.StatusActive), conn("con_b", "b", "personal", "usr_a", catalog.StatusActive),
		conn("con_other", "other", "personal", "usr_b", catalog.StatusActive)}
	raws := []string{manifest.OpHTTPRaw, manifest.OpGraphQLRaw}

	c := catalog.New(registry(t), list, nil)
	c.UseRawOff([]string{"github"})
	for _, op := range raws {
		for _, con := range []string{"a", "con_a", "github@a", "b"} {
			_, err := c.RawConnection(ctx, p, con, op)
			if kelso.CodeOf(err) != problem.PolicyDenied || !strings.Contains(err.Error(), "github") {
				t.Errorf("%s on %s: %v, want policy_denied naming the connector", op, con, err)
			}
			if ke, ok := errors.AsType[*kelso.Error](err); !ok || ke.DecidedBy() == nil || ke.DecidedBy().Layer != kelso.LayerOperator {
				t.Errorf("%s on %s: %+v doesn't name the operator", op, con, err)
			}
		}
		if _, err := c.RawConnection(ctx, p, "other", op); kelso.CodeOf(err) != problem.NotFound {
			t.Errorf("%s on another person's connection: %v, want not_found", op, err)
		}
	}
	if _, err := c.RawConnection(ctx, p, "a", manifest.ToolOp); err != nil {
		t.Errorf("an MCP tool call: %v", err)
	}
	if _, _, err := c.Resolve(ctx, p, "a", "github.issue.get", 0); err != nil {
		t.Errorf("a typed op: %v", err)
	}

	c = catalog.New(registry(t), list, nil)
	c.UseRawOff([]string{"slack"})
	for _, op := range raws {
		if _, err := c.RawConnection(ctx, p, "a", op); err != nil {
			t.Errorf("%s with only slack off: %v", op, err)
		}
	}
}
