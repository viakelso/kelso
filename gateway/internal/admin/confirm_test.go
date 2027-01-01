package admin_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/passkey"
	"viakelso.com/kelso/pkg/passkey/passkeytest"
)

const (
	cloudHost  = "kelso-test.atlassian.net" // matches the Jira manifest's well-known *.atlassian.net
	serverHost = "jira.kelso.test"          // a self-hosted Jira
)

// fakeOwners stands in for the owners' passkeys: the approver set and request options carrying the challenge.
type fakeOwners struct{ set brokerlocal.ApproverSet }

func (f *fakeOwners) Approvers(context.Context, core.WorkspaceID) (brokerlocal.ApproverSet, error) {
	return f.set, nil
}

func (f *fakeOwners) ConfirmationOptions(_ context.Context, challenge []byte, allow [][]byte, ttl time.Duration) (json.RawMessage, error) {
	ac := []map[string]any{}
	for _, c := range allow {
		ac = append(ac, map[string]any{"type": "public-key", "id": base64.RawURLEncoding.EncodeToString(c)})
	}
	return json.Marshal(map[string]any{"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"rpId": "gw.test", "timeout": ttl.Milliseconds(), "allowCredentials": ac, "userVerification": "required"})
}

// confirmWorld is a world whose owner has a passkey the broker pinned.
type confirmWorld struct {
	*world
	key  *passkeytest.Authenticator
	pins brokerlocal.ApproverSet
}

func newConfirmWorld(t *testing.T) *confirmWorld {
	t.Helper()
	return newConfirmWorldWith(t, nil)
}

func newConfirmWorldWith(t *testing.T, change func(*admin.Config)) *confirmWorld {
	t.Helper()
	w := newConfirmWorldOfOne(t, change)
	w.join("colleague")
	return w
}

func newConfirmWorldOfOne(t *testing.T, change func(*admin.Config)) *confirmWorld {
	t.Helper()
	owners := &fakeOwners{}
	w := newWorldOfOne(t, func(c *admin.Config) {
		c.Owners = owners
		if change != nil {
			change(c)
		}
	})
	key := passkeytest.New(t, passkey.AlgES256, "gw.test", "https://gw.test")
	pins := brokerlocal.ApproverSet{V: 1, RPID: "gw.test", Origin: "https://gw.test", Approvers: []brokerlocal.Approver{
		{User: string(w.owner), Cred: key.CredentialID(), Key: key.COSEKey(), Name: "laptop"}}}
	w.broker.pins, owners.set = &pins, pins
	return &confirmWorld{world: w, key: key, pins: pins}
}

func jiraBody(label, host string) *gen.ConnectionCreate {
	return &gen.ConnectionCreate{BrokerGroup: "default", Connector: "atlassian", Label: label, Config: &map[string]string{"host": host}}
}

// credential is the AuthenticationResponseJSON of an assertion.
func credential(as passkey.Assertion) map[string]any {
	b := base64.RawURLEncoding.EncodeToString
	return map[string]any{"id": b(as.Cred), "rawId": b(as.Cred), "type": "public-key", "response": map[string]any{
		"clientDataJSON": b(as.CDJ), "authenticatorData": b(as.AD), "signature": b(as.Sig)}}
}

// prepare asks for a confirmation of body and checks what the client checks: the options' challenge is the
// statement's, and the statement carries the record of the body.
func (w *confirmWorld) prepare(body *gen.ConnectionCreate) (gen.ConnectionConfirmation, []byte) {
	w.t.Helper()
	res, err := w.admin.PrepareConnectionConfirmation(w.as(), gen.PrepareConnectionConfirmationRequestObject{Body: body})
	if err != nil {
		w.t.Fatal(err)
	}
	c := gen.ConnectionConfirmation(res.(gen.PrepareConnectionConfirmation200JSONResponse))
	st, err := base64.RawURLEncoding.DecodeString(c.Statement)
	if err != nil {
		w.t.Fatal(err)
	}
	if c.PublicKey["challenge"] != base64.RawURLEncoding.EncodeToString(brokerlocal.ConfirmationChallenge(st)) {
		w.t.Fatal("the options' challenge isn't the statement's")
	}
	stmt, err := brokerlocal.DecodeStatement(st)
	if err != nil {
		w.t.Fatal(err)
	}
	rec, err := brokerlocal.DecodeRecord(stmt.Rec)
	if err != nil || rec.ID != c.ConnectionId || stmt.Brk != c.Broker || stmt.Brk != string(w.broker.brk) ||
		stmt.Label != body.Label || rec.Config["host"] != (*body.Config)["host"] {
		w.t.Fatalf("statement %+v, record %+v, %v", stmt, rec, err)
	}
	return c, st
}

// confirm prepares and signs a confirmation of body with the owner's passkey.
func (w *confirmWorld) confirm(body *gen.ConnectionCreate) *gen.ConnectionConfirmationProof {
	w.t.Helper()
	c, st := w.prepare(body)
	return &gen.ConnectionConfirmationProof{Statement: c.Statement,
		Credential: credential(w.key.Assert(brokerlocal.ConfirmationChallenge(st)))}
}

func (w *confirmWorld) createJira(body *gen.ConnectionCreate) (gen.Connection, error) {
	res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: body})
	if err != nil {
		return gen.Connection{}, err
	}
	c := gen.Connection(res.(gen.CreateConnection201JSONResponse))
	w.holds(c.Id)
	return c, nil
}

func refusal(err error) string {
	var e *kelso.Error
	if errors.As(err, &e) {
		return e.Refusal
	}
	return ""
}

// A Jira Cloud site is a well-known host: created like a connector without config, its config and fence shown.
func TestCreateWellKnownHost(t *testing.T) {
	w := newConfirmWorld(t)
	c, err := w.createJira(jiraBody("jira-cloud", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != gen.ConnectionStatusActive || c.Config == nil || (*c.Config)["host"] != cloudHost || c.Fence == nil ||
		!slices.Contains(*c.Fence, "https://"+cloudHost+"/rest/api/2/") {
		t.Fatalf("connection %+v", c)
	}
	p := w.broker.creates[len(w.broker.creates)-1]
	if len(p.GetStatement()) != 0 || len(p.GetEvidence()) != 0 {
		t.Fatal("a well-known host was sent with a confirmation")
	}
	// The stored config survives a read.
	if got := w.get(c.Id); got.Config == nil || (*got.Config)["host"] != cloudHost {
		t.Fatalf("read back %+v", got.Config)
	}
	// A well-known host needs no confirmation, and is refused one.
	if _, err := w.admin.PrepareConnectionConfirmation(w.as(), gen.PrepareConnectionConfirmationRequestObject{
		Body: jiraBody("jira-cloud-2", cloudHost)}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("prepare for a well-known host: %v", err)
	}
}

// A self-hosted Jira is created with the owner's confirmation; the broker gets the statement and the evidence.
func TestCreateConfirmedHost(t *testing.T) {
	w := newConfirmWorld(t)
	body := jiraBody("jira-dc", serverHost)
	if _, err := w.createJira(body); refusal(err) != brokerlocal.CodeFenceRequiresLocal {
		t.Fatalf("without a confirmation: %v", err)
	}
	body.Confirmation = w.confirm(body)
	c, err := w.createJira(body)
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != gen.ConnectionStatusActive || (*c.Config)["host"] != serverHost {
		t.Fatalf("connection %+v", c)
	}
	p := w.broker.creates[len(w.broker.creates)-1]
	if len(p.GetStatement()) == 0 || len(p.GetEvidence()) == 0 || p.GetConnectionId() != c.Id {
		t.Fatal("the proposal carries no confirmation")
	}
	ev, err := brokerlocal.DecodeEvidence(p.GetEvidence())
	if err != nil || !bytes.Equal(ev.Cred, w.key.CredentialID()) {
		t.Fatalf("evidence %v", err)
	}
	entries := w.audit.Entries()
	last := entries[len(entries)-1]
	if last.Event != "connection.created" || last.Fields["confirmed_with"] != brokerlocal.Fingerprint(w.key.COSEKey()) {
		t.Fatalf("audit %+v", last)
	}

	// The same confirmation again: its label is taken now, and under another label it no longer matches.
	if _, err := w.createJira(body); err == nil {
		t.Fatal("a replayed confirmation was accepted")
	}
	again := jiraBody("jira-dc-2", serverHost)
	again.Confirmation = body.Confirmation
	if _, err := w.createJira(again); refusal(err) != brokerlocal.CodeConfirmationInvalid {
		t.Fatalf("a replay under another label: %v", err)
	}
	if n := len(w.broker.creates); n != 1 { // the refusals above never reached the broker
		t.Fatalf("%d creates reached the broker", n)
	}
}

func TestCreateConfirmedRefusals(t *testing.T) {
	cases := map[string]func(w *confirmWorld, body *gen.ConnectionCreate){
		"another host": func(_ *confirmWorld, body *gen.ConnectionCreate) {
			(*body.Config)["host"] = "evil.kelso.test"
		},
		"another shortcut": func(_ *confirmWorld, body *gen.ConnectionCreate) {
			// read-only asks for a read ceiling, the default (the workspace's settings) for read and write.
			p := gen.Shortcut("read-only")
			body.Shortcut = &p
		},
		"another passkey": func(w *confirmWorld, body *gen.ConnectionCreate) {
			_, st := w.prepare(jiraBody(body.Label, serverHost))
			other := passkeytest.New(w.t, passkey.AlgES256, "gw.test", "https://gw.test")
			body.Confirmation.Credential = credential(other.Assert(brokerlocal.ConfirmationChallenge(st)))
		},
		"a signature over another statement": func(w *confirmWorld, body *gen.ConnectionCreate) {
			_, st := w.prepare(jiraBody(body.Label, serverHost))
			body.Confirmation.Credential = credential(w.key.Assert(brokerlocal.ConfirmationChallenge(st)))
		},
		"expired": func(w *confirmWorld, _ *gen.ConnectionCreate) {
			w.clock.Advance(admin.ConfirmationLifetime + time.Minute)
		},
		"statement not base64url": func(_ *confirmWorld, body *gen.ConnectionCreate) {
			body.Confirmation.Statement = "%%%"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			w := newConfirmWorld(t)
			body := jiraBody("jira-dc", serverHost)
			body.Confirmation = w.confirm(body)
			mutate(w, body)
			if _, err := w.createJira(body); refusal(err) != brokerlocal.CodeConfirmationInvalid {
				t.Fatalf("err = %v, want %s", err, brokerlocal.CodeConfirmationInvalid)
			}
			if len(w.broker.creates) != 0 {
				t.Fatal("a refused confirmation reached the broker")
			}
		})
	}
}

// Only an owner, as themself, prepares or uses a confirmation; and only with a broker that pins their passkey.
func TestConfirmationNeedsOwnerAndPins(t *testing.T) {
	w := newConfirmWorld(t)
	admin := core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, Roles: []string{"admin"}, Scopes: roleScopes("admin"),
		Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}})
	if _, err := w.admin.PrepareConnectionConfirmation(admin, gen.PrepareConnectionConfirmationRequestObject{
		Body: jiraBody("jira-dc", serverHost)}); kelso.CodeOf(err) != problem.LevelRequired {
		t.Fatalf("prepare as an admin: %v", err)
	}
	body := jiraBody("jira-dc", serverHost)
	body.Confirmation = w.confirm(body)
	if _, err := w.admin.CreateConnection(admin, gen.CreateConnectionRequestObject{Body: body}); kelso.CodeOf(err) != problem.LevelRequired {
		t.Fatalf("create as an admin: %v", err)
	}

	w.broker.mu.Lock()
	w.broker.pins = nil
	w.broker.mu.Unlock()
	if _, err := w.admin.PrepareConnectionConfirmation(w.as(), gen.PrepareConnectionConfirmationRequestObject{
		Body: jiraBody("jira-dc", serverHost)}); refusal(err) != brokerlocal.CodeApproversUnpinned {
		t.Fatalf("prepare without pins: %v", err)
	}
	// The broker itself refuses a confirmation it can't check (an older pin set, a gateway that lies).
	if _, err := w.createJira(body); kelso.CodeOf(err) != problem.BrokerRefused || refusal(err) != brokerlocal.CodeApproversUnpinned {
		t.Fatalf("create at a broker without pins: %v", err)
	}
	// Its connection id is spent: the same confirmation is refused once the broker pins again; a new one works.
	w.broker.mu.Lock()
	w.broker.pins = &w.pins
	w.broker.mu.Unlock()
	if _, err := w.createJira(body); refusal(err) != brokerlocal.CodeConfirmationInvalid {
		t.Fatalf("a spent confirmation: %v", err)
	}
	w.q(func(q *store.Queries) error {
		rows, err := q.ConnectionGet(w.ctx, string(w.wsp), "jira-dc")
		if err == nil && len(rows) == 1 && rows[0].Status != "removed" {
			t.Errorf("a refused create holds its label: %s", rows[0].Status)
		}
		return err
	})

	// A config the connector refuses never reaches a statement; a connector without config takes none.
	if _, err := w.admin.PrepareConnectionConfirmation(w.as(), gen.PrepareConnectionConfirmationRequestObject{
		Body: jiraBody("jira-dc", "Not A Host")}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("invalid host: %v", err)
	}
	gh := &gen.ConnectionCreate{BrokerGroup: "default", Connector: "github", Label: "gh", Config: &map[string]string{"host": serverHost}}
	if _, err := w.createJira(gh); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("config for github: %v", err)
	}
}

// TestConnectionsNameTheAccountsServer: GitLab numbers its accounts per server, so account_id 7 at gitlab.com isn't
// account 7 of another server, and a client that compares accounts needs the server. Jira's id names its site itself.
func TestConnectionsNameTheAccountsServer(t *testing.T) {
	w := newConfirmWorld(t)
	want := map[string]string{}
	for _, body := range []*gen.ConnectionCreate{jiraBody("jira", cloudHost), {BrokerGroup: "default", Connector: "gitlab",
		Label: "gitlab", Config: &map[string]string{"host": "gitlab.com"}}} {
		c, err := w.createJira(body)
		if err != nil {
			t.Fatal(err)
		}
		want[c.Id] = ""
		if body.Connector == "gitlab" {
			want[c.Id] = "gitlab.com"
		}
	}
	list, err := w.admin.ListConnections(w.as(), gen.ListConnectionsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	items := gen.ConnectionPage(list.(gen.ListConnections200JSONResponse)).Items
	if len(items) != len(want) {
		t.Fatalf("%d connections", len(items))
	}
	for _, listed := range items {
		one, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: listed.Id})
		if err != nil {
			t.Fatal(err)
		}
		for from, c := range map[string]gen.Connection{"list": listed, "get": one.(gen.GetConnection200JSONResponse).Body} {
			if got := c.AccountHost; (got == nil) != (want[c.Id] == "") || got != nil && *got != want[c.Id] {
				t.Errorf("%s of %s: account_host %v, want %q", from, c.Label, got, want[c.Id])
			}
		}
	}
}

// A connector whose fence takes no config may still declare settings (Google's sizes): a create carries them
// without a confirmation, checked against their patterns, and nothing else.
func TestCreateCarriesSettings(t *testing.T) {
	w := newConfirmWorld(t)
	for _, bad := range []map[string]string{{"max_items": "0"}, {"max_items": "-1"}, {"host": serverHost}, {"max_pages": "5"}} {
		body := &gen.ConnectionCreate{BrokerGroup: "default", Connector: "google", Label: "mail-bad", Config: &bad}
		if _, err := w.createJira(body); kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("config %v: %v", bad, err)
		}
	}
	body := &gen.ConnectionCreate{BrokerGroup: "default", Connector: "google", Label: "mail",
		Config: &map[string]string{"max_items": "500", "max_recipients": "1000"}}
	c, err := w.createJira(body)
	if err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		rows, err := q.ConnectionGet(w.ctx, string(w.wsp), c.Id)
		if err != nil || len(rows) != 1 {
			return err
		}
		var cfg map[string]string
		if err := json.Unmarshal(rows[0].Config, &cfg); err != nil || cfg["max_items"] != "500" || cfg["max_recipients"] != "1000" {
			t.Errorf("stored config %s", rows[0].Config)
		}
		return nil
	})
}

// The connector list carries a configured connector's config fields and fence templates.
func TestListConnectorsCarriesConfig(t *testing.T) {
	w := newConfirmWorld(t)
	w.q(func(q *store.Queries) error {
		return q.BrokerHello(w.ctx, store.BrokerHelloParams{Version: "v1.2.3", StateDigest: []byte{1},
			Manifests: json.RawMessage(`[{"id":"github","version":"1.0.0","digest":"AA=="},{"id":"jira","version":"1.5.0","digest":"AA=="},{"id":"mail","version":"1.1.0","digest":"AA=="},{"id":"google","version":"1.10.0","digest":"AA=="}]`),
			StoreMode: "local", Now: time.Now(), WorkspaceID: string(w.wsp), ID: string(w.broker.brk)})
	})
	res, err := w.admin.ListConnectors(w.as(), gen.ListConnectorsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	sawMail, sawGoogle := false, false
	for _, it := range res.(gen.ListConnectors200JSONResponse).Items {
		switch it.Connector {
		case "github":
			// A fence without config and one setting, max_items, with its default.
			if it.Config == nil || len(*it.Config) != 1 || (*it.Config)[0].Name != "max_items" || (*it.Config)[0].Default == nil ||
				*(*it.Config)[0].Default != "20" || it.Fence == nil {
				t.Errorf("github config %+v", it.Config)
			}
		case "atlassian":
			// The host the fence takes, then the max_items setting.
			if it.Config == nil || len(*it.Config) != 2 || (*it.Config)[0].Name != "host" || (*it.Config)[1].Name != "max_items" || (*it.Config)[0].Pattern == nil ||
				(*it.Config)[0].WellKnown == nil || !slices.Contains(*(*it.Config)[0].WellKnown, "*.atlassian.net") ||
				it.Fence == nil || !slices.Contains(*it.Fence, "https://{config.host}/rest/api/2/") {
				t.Errorf("atlassian config %+v fence %+v", it.Config, it.Fence)
			}
		case "google":
			// A fence without config, but settings: the form asks them, with their defaults, and its templates
			// have nothing to fill.
			sawGoogle = true
			names := []string{}
			for _, f := range ptrValue(it.Config) {
				names = append(names, f.Name)
				if f.Name == "one_app" { // a statement: nothing counts as it but the person's own
					if f.Default != nil || f.Optional == nil || !*f.Optional {
						t.Errorf("google %+v", f)
					}
					continue
				}
				if f.Default == nil || f.Pattern == nil || f.WellKnown != nil {
					t.Errorf("google %+v", f)
				}
			}
			if !slices.Equal(names, []string{"max_items", "max_body_chars", "max_recipients", "max_attendees", "one_app"}) || it.Fence == nil ||
				slices.ContainsFunc(*it.Fence, func(s string) bool { return strings.Contains(s, "{config.") }) {
				t.Errorf("google config %v fence %v", names, it.Fence)
			}
		case "mail":
			// Optional fields and defaults reach the form: an empty smtp_host leaves the submission entry out, an
			// empty max_items is 100.
			sawMail = true
			fields := map[string]gen.ConnectorConfigField{}
			for _, f := range ptrValue(it.Config) {
				fields[f.Name] = f
			}
			if f := fields["smtp_host"]; f.Optional == nil || !*f.Optional || f.Default != nil {
				t.Errorf("smtp_host %+v", f)
			}
			if f := fields["max_items"]; f.Default == nil || *f.Default != "100" || f.Optional != nil || f.Pattern == nil {
				t.Errorf("max_items %+v", f)
			}
			if f := fields["imap_host"]; f.Default != nil || f.Optional != nil {
				t.Errorf("imap_host %+v", f)
			}
		}
	}
	if !sawMail || !sawGoogle {
		t.Errorf("mail listed %v, google listed %v", sawMail, sawGoogle)
	}
}

func ptrValue[T any](p *[]T) []T {
	if p == nil {
		return nil
	}
	return *p
}

// An owner confirmation covers the connection record, not its policy entry: it never carries full-access, which
// is a loosening made in the permission settings with a touch bound to it. A create without one may name it (its
// step-up is bound to the whole body).
func TestConfirmationRefusesFullAccess(t *testing.T) {
	w := newConfirmWorld(t)
	full := gen.ShortcutFullAccess
	body := jiraBody("jira-dc", serverHost)
	body.Shortcut = &full
	if _, err := w.admin.PrepareConnectionConfirmation(w.as(), gen.PrepareConnectionConfirmationRequestObject{Body: body}); kelso.CodeOf(err) != problem.InvalidInput ||
		!strings.Contains(err.Error(), "full-access") {
		t.Fatalf("prepare: %v", err)
	}
	plain := jiraBody("jira-dc", serverHost)
	plain.Confirmation = w.confirm(plain)
	plain.Shortcut = &full
	if _, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: plain}); kelso.CodeOf(err) != problem.InvalidInput ||
		!strings.Contains(err.Error(), "full-access") {
		t.Fatalf("create: %v", err)
	}
}

// An owner confirmation holds the scope too: a create that names none makes the record the passkey signed, whoever
// joined since.
func TestConfirmedCreateKeepsItsScope(t *testing.T) {
	w := newConfirmWorldOfOne(t, nil)
	body := jiraBody("jira-dc", serverHost)
	body.Confirmation = w.confirm(body)
	w.join("second")
	c, err := w.createJira(body)
	if err != nil {
		t.Fatal(err)
	}
	if rec := w.broker.records[c.Id]; rec.Scope != brokerlocal.ScopePersonal || rec.Owner != string(w.owner) {
		t.Fatalf("record %+v", rec)
	}
}
