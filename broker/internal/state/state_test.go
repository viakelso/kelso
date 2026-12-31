package state_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func TestDefaultSettingsAtFirstStart(t *testing.T) {
	e := newEnv(t)
	st, err := e.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if st.MaxInflight != 32 || st.CreationCap.Access != brokerlocal.AccessRead || st.CreationCap.Raw != brokerlocal.TierDeny {
		t.Fatalf("default settings %+v", st)
	}
}

func TestCreateClippedToCap(t *testing.T) {
	e := newEnv(t)
	// The cap of a broker set up with file support, once its gateway announced the file protocol: files: read, 25 MiB
	// (25 Decisions; kelso-broker writes it at that Welcome, cmd/kelso-broker files.go).
	e.st.SetGatewayFileProtocol(grant.FileProtocol)
	st, err := e.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if brokerlocal.HasFileFields(st.CreationCap) {
		t.Fatalf("the state's first cap has file fields: %+v", st.CreationCap)
	}
	st.CreationCap = ceiling.JoinCreationCap()
	if err := e.st.LocalApplySettings(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	o := e.create(e.githubRecord(conA, wide()))
	expectOutcome(t, o, brokerlocal.OutcomeClipped, "")
	stored, err := brokerlocal.DecodeRecord(o.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	c := stored.Ceiling
	if c.Access != brokerlocal.AccessRead || c.Raw != brokerlocal.TierDeny || c.MCP != brokerlocal.TierDeny ||
		c.Rate != (brokerlocal.Rate{RPS: 5, Burst: 20, Concurrency: 4}) {
		t.Fatalf("ceiling not clipped to the cap: %+v", c)
	}
	got, ok, err := e.st.Record(conA)
	if err != nil || !ok || !bytes.Equal(marshal(t, got), o.GetObject()) {
		t.Fatalf("stored record differs from the reported one")
	}
	// The clipped proposal didn't ask for files: absent files is read (downloads are reads, 25 Broker-local state),
	// so the clip keeps the level absent and caps its downloads at the cap's 25 MiB.
	if c.Files != "" || c.MaxFileBytes == nil || *c.MaxFileBytes != 25<<20 || c.FileHosts != nil {
		t.Fatalf("file fields of a proposal without them: %+v", c)
	}
	// A proposal already within the cap is applied as is: no outcome record, the stored one the proposal.
	within := brokerlocal.DefaultCreationCap()
	n := uint64(1 << 20)
	within.MaxFileBytes = &n
	prop := e.githubRecord(conB, within)
	o = e.create(prop)
	expectOutcome(t, o, brokerlocal.OutcomeApplied, "")
	if len(o.GetObject()) != 0 {
		t.Fatalf("an applied outcome carries a record: %q", o.GetObject())
	}
	if got, ok, err := e.st.Record(conB); err != nil || !ok || !bytes.Equal(marshal(t, got), marshal(t, prop)) {
		t.Fatal("the stored record differs from the proposal")
	}
	// A proposal with files: read and no max_file_bytes (the manifest's, possibly above the cap) is clipped to
	// the cap's 25 MiB.
	fl := brokerlocal.DefaultCreationCap()
	fl.Files = brokerlocal.TierRead
	o = e.create(e.githubRecord(conC, fl))
	expectOutcome(t, o, brokerlocal.OutcomeClipped, "")
	stored, err = brokerlocal.DecodeRecord(o.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	if c := stored.Ceiling; c.Files != brokerlocal.TierRead || c.MaxFileBytes == nil || *c.MaxFileBytes != 25<<20 {
		t.Fatalf("files proposal clipped to %+v", c)
	}
}

func TestCreateRefusals(t *testing.T) {
	e := newEnv(t)
	expectOutcome(t, e.create(e.githubRecord(conA, wide())), brokerlocal.OutcomeClipped, "")

	cases := map[string]struct {
		mut  func(*brokerlocal.ConnectionRecord)
		code string
	}{
		"id exists":         {func(r *brokerlocal.ConnectionRecord) { r.ID = conA }, brokerlocal.CodeConnectionExists},
		"unknown connector": {func(r *brokerlocal.ConnectionRecord) { r.Connector = "jira" }, brokerlocal.CodeManifestUnknown},
		"unknown major":     {func(r *brokerlocal.ConnectionRecord) { r.Major = 2 }, brokerlocal.CodeManifestUnknown},
		"fence takes config": {func(r *brokerlocal.ConnectionRecord) {
			r.Connector, r.Config = "ghes", map[string]string{"host": "git.example.org"}
			r.Fence = map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "git.example.org", PathPrefix: "/api/v3/"}}}
			r.Slots = []string{"default"}
		}, brokerlocal.CodeFenceRequiresLocal},
		"wider fence": {func(r *brokerlocal.ConnectionRecord) {
			r.Fence["default"] = append(r.Fence["default"], brokerlocal.FenceEntry{Scheme: "https", Host: "evil.example", PathPrefix: "/"})
		}, brokerlocal.CodeInvalidObject},
		"other fence path": {func(r *brokerlocal.ConnectionRecord) {
			r.Fence["default"] = []brokerlocal.FenceEntry{{Scheme: "https", Host: "api.github.com", PathPrefix: "/repos/"}}
		}, brokerlocal.CodeInvalidObject},
		"slots":      {func(r *brokerlocal.ConnectionRecord) { r.Slots = []string{"default"} }, brokerlocal.CodeInvalidObject},
		"account":    {func(r *brokerlocal.ConnectionRecord) { r.Account = "1001" }, brokerlocal.CodeInvalidObject},
		"address":    {func(r *brokerlocal.ConnectionRecord) { r.AccountActsAs = "ann@example.com" }, brokerlocal.CodeInvalidObject},
		"shared":     {func(r *brokerlocal.ConnectionRecord) { v := true; r.AllowSharedAccount = &v }, brokerlocal.CodeInvalidObject},
		"config":     {func(r *brokerlocal.ConnectionRecord) { r.Config = map[string]string{"host": "x"} }, brokerlocal.CodeInvalidObject},
		"bad record": {func(r *brokerlocal.ConnectionRecord) { r.Scope = "public" }, brokerlocal.CodeInvalidObject},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := e.githubRecord(conB, wide())
			tc.mut(&r)
			o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCreate,
				ConnectionId: r.ID, Object: marshal(t, r)})
			expectOutcome(t, o, brokerlocal.OutcomeRefused, tc.code)
		})
	}
	// Structural refusals.
	for name, p := range map[string]*brokerv1.ChangeProposal{
		"no change id": {Kind: state.KindCreate, ConnectionId: conC, Object: marshal(t, e.githubRecord(conC, wide()))},
		"id mismatch":  {ChangeId: "c1", Kind: state.KindCreate, ConnectionId: conB, Object: marshal(t, e.githubRecord(conC, wide()))},
		"garbage":      {ChangeId: "c2", Kind: state.KindCreate, ConnectionId: conC, Object: []byte{0xa1, 0x01}},
		"no kind":      {ChangeId: "c3", ConnectionId: conC, Object: marshal(t, e.githubRecord(conC, wide()))},
		"sealed":       {ChangeId: "c4", Kind: state.KindCreate, ConnectionId: conC, Object: marshal(t, e.githubRecord(conC, wide())), Sealed: []byte{1}},
		"nil":          nil,
	} {
		t.Run(name, func(t *testing.T) {
			expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
		})
	}
	if _, ok, _ := e.st.Record(conB); ok {
		t.Fatal("a refused proposal was stored")
	}
	// An id that existed and was deleted is never reused.
	if err := e.st.LocalDeleteConnection(context.Background(), conA); err != nil {
		t.Fatal(err)
	}
	expectOutcome(t, e.create(e.githubRecord(conA, wide())), brokerlocal.OutcomeRefused, brokerlocal.CodeConnectionExists)
}

// putOverTunnel sends a CREDENTIAL proposal and then the put grant naming it.
func (e *env) putOverTunnel(con, secret string) (*brokerv1.CredentialResult, error) {
	e.t.Helper()
	return e.putSigned(con, secret, "")
}

// putSigned is putOverTunnel with the consumer the gateway signed.
func (e *env) putSigned(con, secret, consumer string) (*brokerv1.CredentialResult, error) {
	e.t.Helper()
	id := changeID()
	if o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: id, Kind: state.KindCredential,
		ConnectionId: con, Slot: "default", Sealed: e.seal(con, "default", secret)}); o != nil {
		e.t.Fatalf("credential proposal refused at once: %s", o.GetCode())
	}
	g := grant.Grant{Con: con, Act: grant.Action{K: grant.ActionCredential, Op: state.OpPut, Slot: "default", Change: id, Consumer: consumer}}
	return e.st.ExecCredential(context.Background(), g, &brokerv1.CredentialAction{Op: state.OpPut, Slot: "default", ChangeId: id})
}

// Regression: a second connection created over the tunnel can't pin an account another connection holds, and a
// created ceiling is clipped to the cap.
func TestN1SecondConnectionCannotPinHeldAccount(t *testing.T) {
	e := newEnv(t)
	first, second := canary.GitHubPAT("n1-first"), canary.GitHubPAT("n1-second")
	e.prober.set(first, "1001")
	e.prober.set(second, "1001") // another token for the same account (e.g. a silent re-consent)

	expectOutcome(t, e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	res, err := e.putOverTunnel(conA, first)
	if err != nil {
		t.Fatal(err)
	}
	if res.GetAccountId() != "1001" {
		t.Fatalf("account %q", res.GetAccountId())
	}

	// The gateway creates a sibling with a wide ceiling: clipped to the cap.
	o := e.create(e.githubRecord(conB, wide()))
	expectOutcome(t, o, brokerlocal.OutcomeClipped, "")
	if rec, _ := brokerlocal.DecodeRecord(o.GetObject()); rec.Ceiling.Access != brokerlocal.AccessRead {
		t.Fatalf("sibling ceiling %+v", rec.Ceiling)
	}
	// Binding the sibling to the held account is refused, by put …
	_, err = e.putOverTunnel(conB, second)
	if code := grant.RefusalCode(err); code != grant.RefusalAccountPinnedElsewhere {
		t.Fatalf("put on sibling: %v", err)
	}
	// … and by the broker's own OAuth exchange (CommitCredential over the tunnel).
	_, err = e.st.CommitCredential(context.Background(), state.Commit{Connection: conB, Slot: "default",
		Kind: store.KindOAuth2, Secret: []byte(second), Source: state.SourceTunnel})
	if state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
		t.Fatalf("oauth on sibling: %v", err)
	}
	rec, _, _ := e.st.Record(conB)
	if rec.Account != "" {
		t.Fatal("the sibling got a pin")
	}
	if _, err := e.store.Credential(context.Background(), conB, "default"); err == nil {
		t.Fatal("the sibling stored a credential")
	}
	// The local operator can allow sharing for that connection.
	allow := true
	if _, err := e.st.LocalEditConnection(context.Background(), conB, state.LocalEdit{AllowSharedAccount: &allow}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.putOverTunnel(conB, second); err != nil {
		t.Fatalf("shared account after local allow: %v", err)
	}
	// The first holder still rotates its own credential after the account became shared.
	third := canary.GitHubPAT("n1-third")
	e.prober.set(third, "1001")
	if _, err := e.putOverTunnel(conA, third); err != nil {
		t.Fatalf("rotate on the first holder: %v", err)
	}
}

// A connection disabled at the broker (what removing it in the admin does) keeps blocking its account for pins made
// over the tunnel and by the local operator; only deleting it on the host frees the account.
func TestDisabledHolderBlocksUntilDeletedLocally(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	first, second := canary.GitHubPAT("free-first"), canary.GitHubPAT("free-second")
	e.prober.set(first, "1001")
	e.prober.set(second, "1001")
	expectOutcome(t, e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	if _, err := e.putOverTunnel(conA, first); err != nil {
		t.Fatal(err)
	}
	expectOutcome(t, e.create(e.githubRecord(conB, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	// The refusal names the holder (the local operator's message; the gateway names it from its rows).
	var ce *state.ChangeError
	if _, err := e.st.CommitCredential(ctx, state.Commit{Connection: conB, Slot: "default", Kind: store.KindToken,
		Secret: []byte(second), Source: state.SourceLocal}); !errors.As(err, &ce) ||
		ce.Code != brokerlocal.CodeAccountPinnedElsewhere || ce.Reason != conA {
		t.Fatalf("live sibling: %v", err)
	}

	// The gateway disables conA (removed in the admin). That alone must not free the account: otherwise a gateway
	// could move it to a sibling with a wider ceiling whose OAuth app the provider re-consents silently.
	rec, _, _ := e.st.Record(conA)
	rec.Status = brokerlocal.StatusDisabled
	expectOutcome(t, e.narrow(rec), brokerlocal.OutcomeApplied, "")
	if _, err := e.putOverTunnel(conB, second); grant.RefusalCode(err) != grant.RefusalAccountPinnedElsewhere {
		t.Fatalf("sealed put after the holder was disabled: %v", err)
	}
	if _, err := e.st.CommitCredential(ctx, state.Commit{Connection: conB, Slot: "default", Kind: store.KindOAuth2,
		Secret: []byte(second), Source: state.SourceTunnel}); !errors.As(err, &ce) ||
		ce.Code != brokerlocal.CodeAccountPinnedElsewhere || ce.Reason != conA {
		t.Fatalf("oauth commit after the holder was disabled: %v", err)
	}
	if got, _, _ := e.st.Record(conB); got.Account != "" {
		t.Fatalf("conB pinned the account: %+v", got)
	}

	// Deleting conA on the host frees the account.
	if err := e.st.LocalDeleteConnection(ctx, conA); err != nil {
		t.Fatal(err)
	}
	if _, err := e.putOverTunnel(conB, second); err != nil {
		t.Fatalf("pin after the holder was deleted locally: %v", err)
	}
	if got, _, _ := e.st.Record(conB); got.Account != "1001" {
		t.Fatalf("conB: %+v", got)
	}
}

func TestAccountPinAndProbe(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a1, a2, bad := canary.GitHubPAT("pin-1"), canary.GitHubPAT("pin-2"), canary.GitHubPAT("pin-bad")
	e.prober.set(a1, "1001")
	e.prober.set(a2, "2002")
	e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap()))
	if _, err := e.putOverTunnel(conA, a1); err != nil {
		t.Fatal(err)
	}
	// Another account on the same connection: account_mismatch, old credential stays.
	if _, err := e.putOverTunnel(conA, a2); grant.RefusalCode(err) != grant.RefusalAccountMismatch {
		t.Fatalf("other account: %v", err)
	}
	// The probe fails: account_probe_failed, old credential stays.
	if _, err := e.putOverTunnel(conA, bad); grant.RefusalCode(err) != grant.RefusalAccountProbeFailed {
		t.Fatalf("probe failure: %v", err)
	}
	// An account id that no receipt can name is no answer to who it is: pinned, it would cost each call its account.
	for i, id := range []string{strings.Repeat("9", grant.MaxAccountID+1), "10\n01"} {
		tok := canary.GitHubPAT(fmt.Sprintf("pin-odd-%d", i))
		e.prober.set(tok, id)
		if _, err := e.putOverTunnel(conA, tok); grant.RefusalCode(err) != grant.RefusalAccountProbeFailed {
			t.Fatalf("account id %.8q: %v", id, err)
		}
	}
	// The probe couldn't reach the server: endpoint_unreachable, its reason naming the endpoint, both over
	// the tunnel (the grant error's reason becomes the result's refusal_detail) and on the host; the old credential
	// stays.
	_, err := e.putOverTunnel(conA, "unreachable:submission://smtp.example.com:465")
	if ge, ok := errors.AsType[*grant.Error](err); !ok || ge.Code != grant.RefusalEndpointUnreachable ||
		!strings.HasPrefix(ge.Reason, "submission://smtp.example.com:465: connect timeout;") {
		t.Fatalf("unreachable over the tunnel: %v", err)
	}
	_, err = e.st.CommitCredential(ctx, state.Commit{Connection: conA, Slot: "default", Kind: store.KindToken,
		Source: state.SourceLocal, Secret: []byte("unreachable:imap://imap.example.com:993")})
	if state.Code(err) != brokerlocal.CodeEndpointUnreachable || !strings.HasPrefix(state.ReasonOf(err), "imap://imap.example.com:993: connect timeout;") {
		t.Fatalf("unreachable on the host: %v", err)
	}
	c, err := e.store.Credential(ctx, conA, "default")
	if err != nil || string(c.SecretUnsent()) != a1 || c.Version != 1 {
		t.Fatalf("old credential: %v %v", c, err)
	}
	// A rotate to the same account succeeds.
	a1b := canary.GitHubPAT("pin-1b")
	e.prober.set(a1b, "1001")
	if _, err := e.putOverTunnel(conA, a1b); err != nil {
		t.Fatal(err)
	}
	// check probes the stored credential against the pin.
	g := grant.Grant{Con: conA, Act: grant.Action{K: grant.ActionCredential, Op: state.OpCheck}}
	if res, err := e.st.ExecCredential(ctx, g, &brokerv1.CredentialAction{Op: state.OpCheck}); err != nil || res.GetAccountId() != "1001" {
		t.Fatalf("check: %v %v", res, err)
	}
	e.prober.set(a1b, "3003") // the token now belongs to someone else
	if _, err := e.st.ExecCredential(ctx, g, &brokerv1.CredentialAction{Op: state.OpCheck}); grant.RefusalCode(err) != grant.RefusalAccountMismatch {
		t.Fatalf("check after account change: %v", err)
	}
}

func TestCredentialProposals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap()))
	e.create(e.githubRecord(conB, brokerlocal.DefaultCreationCap()))
	sec := canary.GitHubPAT("prop")
	e.prober.set(sec, "1001")

	apply := func(p *brokerv1.ChangeProposal) *brokerv1.ChangeOutcome { return e.st.Apply(ctx, p) }
	// The app slot takes the OAuth app's client id and secret together (an app-credential), never a bare secret;
	// the commit stores it as kind app with the client id and probes nothing.
	expectOutcome(t, apply(&brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCredential, ConnectionId: conA,
		Slot: "app", Sealed: e.seal(conA, "app", canary.ClientSecret("app"))}), brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
	appCred, err := brokerlocal.MarshalAppCredential(brokerlocal.AppCredential{ClientID: "Iv1.web", Secret: []byte(canary.ClientSecret("app"))})
	if err != nil {
		t.Fatal(err)
	}
	appChange := changeID()
	if o := apply(&brokerv1.ChangeProposal{ChangeId: appChange, Kind: state.KindCredential, ConnectionId: conA, Slot: "app",
		Sealed: e.seal(conA, "app", string(appCred))}); o != nil {
		t.Fatalf("app credential not held: %v", o)
	}
	probes := e.prober.count()
	res, err := e.st.ExecCredential(ctx, grant.Grant{Con: conA, Act: grant.Action{K: grant.ActionCredential, Op: state.OpPut,
		Slot: "app", Change: appChange}}, &brokerv1.CredentialAction{Op: state.OpPut, Slot: "app", ChangeId: appChange})
	if err != nil || res.GetClientId() != "Iv1.web" || res.GetAccountId() != "" || e.prober.count() != probes {
		t.Fatalf("app put: %v %v (probes %d -> %d)", res, err, probes, e.prober.count())
	}
	if c, err := e.st.Store().Credential(ctx, conA, "app"); err != nil || c.Kind != store.KindApp || c.ClientID != "Iv1.web" ||
		string(c.SecretUnsent()) != canary.ClientSecret("app") {
		t.Fatalf("stored app credential: %v %v", c, err)
	}
	// Once the local operator sets the app on the host, the tunnel can no longer replace it: a gateway swapping in
	// its own client would receive the next sign-in's code.
	if _, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: conA, Slot: "app", Kind: store.KindApp,
		Secret: []byte(canary.ClientSecret("host")), ClientID: "Iv1.host"}); err != nil {
		t.Fatal(err)
	}
	hostChange := changeID()
	if o := apply(&brokerv1.ChangeProposal{ChangeId: hostChange, Kind: state.KindCredential, ConnectionId: conA, Slot: "app",
		Sealed: e.seal(conA, "app", string(appCred))}); o != nil {
		t.Fatalf("app credential not held: %v", o)
	}
	if _, err := e.st.ExecCredential(ctx, grant.Grant{Con: conA, Act: grant.Action{K: grant.ActionCredential, Op: state.OpRotate,
		Slot: "app", Change: hostChange}}, &brokerv1.CredentialAction{Op: state.OpRotate, Slot: "app", ChangeId: hostChange}); grant.RefusalCode(err) != grant.RefusalLocalOnly {
		t.Fatalf("tunnel replaced a host-set app: %v", err)
	}
	if c, err := e.st.Store().Credential(ctx, conA, "app"); err != nil || c.ClientID != "Iv1.host" || !c.Local {
		t.Fatalf("host-set app after the refused rotate: %v %v", c, err)
	}
	// A blob sealed for another connection, slot or broker doesn't open.
	expectOutcome(t, apply(&brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCredential, ConnectionId: conA,
		Slot: "default", Sealed: e.seal(conB, "default", sec)}), brokerlocal.OutcomeRefused, brokerlocal.CodeSealMismatch)
	expectOutcome(t, apply(&brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCredential, ConnectionId: conA,
		Slot: "default", Sealed: e.seal(conA, "oauth", sec)}), brokerlocal.OutcomeRefused, brokerlocal.CodeSealMismatch)
	// Unknown connection, unknown slot, missing blob.
	expectOutcome(t, apply(&brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCredential, ConnectionId: conC,
		Slot: "default", Sealed: e.seal(conC, "default", sec)}), brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
	expectOutcome(t, apply(&brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCredential, ConnectionId: conA,
		Slot: "nope", Sealed: e.seal(conA, "nope", sec)}), brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
	expectOutcome(t, apply(&brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCredential, ConnectionId: conA,
		Slot: "default"}), brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)

	// A put without a held change, or naming another connection's change, is change_required.
	id := changeID()
	if o := apply(&brokerv1.ChangeProposal{ChangeId: id, Kind: state.KindCredential, ConnectionId: conA, Slot: "default",
		Sealed: e.seal(conA, "default", sec)}); o != nil {
		t.Fatalf("held proposal answered: %v", o)
	}
	if !e.st.PendingChange(id, conA, "default") || e.st.PendingChange(id, conB, "default") {
		t.Fatal("PendingChange")
	}
	put := func(con, change string) error {
		g := grant.Grant{Con: con, Act: grant.Action{K: grant.ActionCredential, Op: state.OpPut, Change: change}}
		_, err := e.st.ExecCredential(ctx, g, &brokerv1.CredentialAction{Op: state.OpPut, ChangeId: change})
		return err
	}
	if err := put(conB, id); grant.RefusalCode(err) != grant.RefusalChangeRequired {
		t.Fatalf("other connection's change: %v", err)
	}
	if err := put(conA, "chg_unknown"); grant.RefusalCode(err) != grant.RefusalChangeRequired {
		t.Fatalf("unknown change: %v", err)
	}
	if err := put(conA, id); err != nil {
		t.Fatal(err)
	}
	// The change is consumed: a second grant naming it is refused.
	if err := put(conA, id); grant.RefusalCode(err) != grant.RefusalChangeRequired {
		t.Fatalf("replayed change: %v", err)
	}
	// Held changes expire.
	id2 := changeID()
	apply(&brokerv1.ChangeProposal{ChangeId: id2, Kind: state.KindCredential, ConnectionId: conA, Slot: "default", Sealed: e.seal(conA, "default", sec)})
	e.clock.Advance(state.PendingTTL + 1)
	if err := put(conA, id2); grant.RefusalCode(err) != grant.RefusalChangeRequired {
		t.Fatalf("expired change: %v", err)
	}
	// delete and disable are not tunnel operations.
	for _, op := range []string{state.OpDelete, state.OpDisable, "bogus"} {
		g := grant.Grant{Con: conA, Act: grant.Action{K: grant.ActionCredential, Op: op}}
		if _, err := e.st.ExecCredential(ctx, g, &brokerv1.CredentialAction{Op: op}); grant.RefusalCode(err) != grant.RefusalLocalOnly {
			t.Fatalf("%s over the tunnel: %v", op, err)
		}
	}
	// The outcomes reach the next StateReport. The put pinned the account, so its outcome carries the stored record:
	// the gateway's copy must match the record digest it is about to see, or it can't narrow or disable later.
	rep, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	var applied int
	for _, o := range rep.GetChanges() {
		if o.GetKind() == state.KindCredential && o.GetStatus() == brokerlocal.OutcomeApplied && o.GetChangeId() == id {
			applied++
			got, err := brokerlocal.DecodeRecord(o.GetObject())
			if err != nil || got.ID != conA || got.Account != "1001" {
				t.Fatalf("pinning outcome's record %+v: %v", got, err)
			}
			d := sha256.Sum256(o.GetObject())
			for _, obj := range rep.GetObjects() {
				if obj.GetId() == conA && !bytes.Equal(obj.GetSha256(), d[:]) {
					t.Fatal("the outcome's record differs from the reported digest")
				}
			}
		}
	}
	if applied != 1 {
		t.Fatalf("credential outcome reported %d times", applied)
	}
}

func TestNarrow(t *testing.T) {
	e := newEnv(t)
	e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap()))
	sec := canary.GitHubPAT("narrow")
	e.prober.set(sec, "1001")
	if _, err := e.putOverTunnel(conA, sec); err != nil {
		t.Fatal(err)
	}
	stored, _, _ := e.st.Record(conA)

	// The gateway omits the broker-set account: kept, and a narrower ceiling applies.
	n := stored
	n.Account = ""
	n.Ceiling.Ops = []string{"github.issue.*"}
	n.Ceiling.Rate.RPS = 1
	expectOutcome(t, e.narrow(n), brokerlocal.OutcomeApplied, "")
	got, _, _ := e.st.Record(conA)
	if got.Account != "1001" || got.Ceiling.Ops[0] != "github.issue.*" {
		t.Fatalf("after narrow: %+v", got)
	}
	// Disabling is narrowing.
	d := got
	d.Status = brokerlocal.StatusDisabled
	expectOutcome(t, e.narrow(d), brokerlocal.OutcomeApplied, "")
	for name, mut := range map[string]func(*brokerlocal.ConnectionRecord){
		"wider ops": func(r *brokerlocal.ConnectionRecord) { r.Ceiling.Ops = []string{"*"} },
		"write":     func(r *brokerlocal.ConnectionRecord) { r.Ceiling.Access = brokerlocal.AccessReadWrite },
		"rate":      func(r *brokerlocal.ConnectionRecord) { r.Ceiling.Rate.Burst = 1000 },
		"re-enable": func(r *brokerlocal.ConnectionRecord) { r.Status = brokerlocal.StatusActive },
		"account":   func(r *brokerlocal.ConnectionRecord) { r.Account = "2002" },
		"address":   func(r *brokerlocal.ConnectionRecord) { r.AccountActsAs = "ann@example.com" },
		"shared":    func(r *brokerlocal.ConnectionRecord) { v := true; r.AllowSharedAccount = &v },
		"scope": func(r *brokerlocal.ConnectionRecord) {
			r.Scope = brokerlocal.ScopePersonal
			r.Owner = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
		},
		"fence":        func(r *brokerlocal.ConnectionRecord) { r.Fence["default"][0].Host = "evil.example" },
		"raw tier":     func(r *brokerlocal.ConnectionRecord) { r.Ceiling.Raw = brokerlocal.TierRead },
		"drop roots":   func(r *brokerlocal.ConnectionRecord) { r.Ceiling.RootPrincipals = nil },
		"connector":    func(r *brokerlocal.ConnectionRecord) { r.Connector = "slack" },
		"unknown conn": func(r *brokerlocal.ConnectionRecord) { r.ID = conC },
	} {
		t.Run(name, func(t *testing.T) {
			cur, _, _ := e.st.Record(conA)
			cur.Fence = map[string][]brokerlocal.FenceEntry{"default": append([]brokerlocal.FenceEntry(nil), cur.Fence["default"]...), "oauth": cur.Fence["oauth"]}
			if name == "drop roots" {
				cur.Ceiling.RootPrincipals = []string{"usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
				expectOutcome(t, e.narrow(cur), brokerlocal.OutcomeApplied, "")
			}
			mut(&cur)
			o := e.narrow(cur)
			want := brokerlocal.CodeWideningRequiresLocal
			if name == "unknown conn" {
				want = brokerlocal.CodeConnectionUnknown
			}
			expectOutcome(t, o, brokerlocal.OutcomeRefused, want)
		})
	}
}

func TestSettingsNarrowOnly(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	st, _ := e.st.Settings()
	narrower := st
	narrower.MaxInflight = 8
	narrower.CreationCap.Ops = []string{"github.*"}
	expectOutcome(t, e.st.Apply(ctx, &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindSettings, Object: marshal(t, narrower)}),
		brokerlocal.OutcomeApplied, "")
	wider := narrower
	wider.MaxInflight = 64
	expectOutcome(t, e.st.Apply(ctx, &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindSettings, Object: marshal(t, wider)}),
		brokerlocal.OutcomeRefused, brokerlocal.CodeWideningRequiresLocal)
	expectOutcome(t, e.st.Apply(ctx, &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindSettings, ConnectionId: conA, Object: marshal(t, narrower)}),
		brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
	// The local operator widens.
	if err := e.st.LocalApplySettings(ctx, wider); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.st.Settings(); got.MaxInflight != 64 {
		t.Fatalf("settings %+v", got)
	}
}

func TestLocalOperator(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	// A connector whose fence takes config can be added locally.
	rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
		Config: map[string]string{"host": "git.example.org"}, Ceiling: ptr(wide()), Label: "work-ghes", Preset: "approve-writes"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Fence["default"][0].Host != "git.example.org" || rec.Ceiling.Access != brokerlocal.AccessReadWrite {
		t.Fatalf("local record %+v", rec)
	}
	if _, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1, Config: map[string]string{"host": "bad host!"}}); state.Code(err) != brokerlocal.CodeInvalidObject {
		t.Fatalf("bad config: %v", err)
	}
	rep, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, o := range rep.GetChanges() {
		if o.GetStatus() == brokerlocal.OutcomeAppliedLocally && o.GetId() == rec.ID && o.GetLabel() == "work-ghes" &&
			o.GetPreset() == "approve-writes" && o.GetChangeId() == "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("applied_locally not reported: %v", rep.GetChanges())
	}
	// The app slot is set locally, without a probe; its client id is reported, never the secret.
	gh, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	calls := e.prober.calls
	if _, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: gh.ID, Slot: "app", Kind: store.KindApp,
		Secret: []byte(canary.ClientSecret("local-app")), ClientID: "Iv1.client"}); err != nil {
		t.Fatal(err)
	}
	if e.prober.calls != calls {
		t.Fatal("the app slot was probed")
	}
	rep, _ = e.st.Report()
	if n := len(rep.GetChanges()); n != 2 || rep.GetChanges()[1].GetAppClientId() != "Iv1.client" {
		t.Fatalf("app outcome %v", rep.GetChanges())
	}
	// A token set on the host is probed: its outcome carries the pinned record and the account's label, the only
	// way the gateway learns who a host-made connection's account is.
	tok := canary.GitHubPAT("local-default")
	e.prober.set(tok, "3003")
	if _, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: gh.ID, Slot: "default", Kind: store.KindToken, Secret: []byte(tok)}); err != nil {
		t.Fatal(err)
	}
	rep, _ = e.st.Report()
	if last := rep.GetChanges()[len(rep.GetChanges())-1]; last.GetStatus() != brokerlocal.OutcomeAppliedLocally ||
		last.GetAccountLabel() != "user-3003" || len(last.GetObject()) == 0 {
		t.Fatalf("credential outcome %v", last)
	}
	// The report says what fills each slot: kind and when, never the secret.
	slots := map[string]*brokerv1.CredentialSlotState{}
	for _, c := range rep.GetCredentials() {
		if c.GetConnectionId() == gh.ID {
			slots[c.GetSlot()] = c
		}
	}
	if d := slots["default"]; len(slots) != 2 || d == nil || d.GetKind() != store.KindToken || d.GetStoredAtUnix() == 0 ||
		d.GetExpiresAtUnix() != 0 || slots["app"].GetKind() != store.KindApp {
		t.Fatalf("credential slots %v", rep.GetCredentials())
	}
	if strings.Contains(rep.String(), tok) {
		t.Fatal("the report carries the secret")
	}
	// Moving the account pin, then deleting.
	acct := "4004"
	if _, err := e.st.LocalEditConnection(ctx, gh.ID, state.LocalEdit{Account: &acct}); err != nil {
		t.Fatal(err)
	}
	other, _ := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1})
	if _, err := e.st.LocalEditConnection(ctx, other.ID, state.LocalEdit{Account: &acct}); state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
		t.Fatalf("pin held account: %v", err)
	}
	if err := e.st.LocalDeleteCredential(ctx, gh.ID, "app"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.LocalDeleteConnection(ctx, gh.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.LocalEditConnection(ctx, other.ID, state.LocalEdit{Account: &acct}); err != nil {
		t.Fatalf("pin after the holder was deleted: %v", err)
	}
	// Upgrading to an unknown major is refused.
	if _, err := e.st.LocalUpgradeConnection(ctx, other.ID, 2, nil); state.Code(err) != brokerlocal.CodeManifestUnknown {
		t.Fatalf("upgrade: %v", err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestChangeLogChainAndDigest(t *testing.T) {
	e := newEnv(t)
	d0, _, err := e.st.Digest()
	if err != nil {
		t.Fatal(err)
	}
	e.create(e.githubRecord(conA, wide()))
	e.create(e.githubRecord(conA, wide())) // refused: logged too
	d1, objs, _ := e.st.Digest()
	if d0 == d1 || len(objs) != 2 {
		t.Fatalf("digest did not change or objects %d", len(objs))
	}
	if err := e.st.PinTrustBundle([]byte("bundle")); err != nil {
		t.Fatal(err)
	}
	if d2, _, _ := e.st.Digest(); d2 == d1 {
		t.Fatal("trust bundle not in the digest")
	}
	n, _, err := e.st.VerifyChangeLog(idPub)
	if err != nil || n != 4 {
		t.Fatalf("verify: %d %v", n, err)
	}
	log, err := e.st.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	if log[0].Source != state.SourceLocal || log[1].Outcome != brokerlocal.OutcomeClipped ||
		log[2].Outcome != brokerlocal.OutcomeRefused || log[2].Code != brokerlocal.CodeConnectionExists {
		t.Fatalf("log %+v", log)
	}
	// The trust bundle pin is a logged local change with the bundle hashes, and is reported.
	tb := log[3]
	if tb.Source != state.SourceLocal || tb.Kind != brokerlocal.KindSettings || tb.ID != state.TrustBundleID ||
		!bytes.Equal(tb.PrevDigest, make([]byte, 32)) || !bytes.Equal(tb.NewDigest, grant.TrustBundleHash([]byte("bundle"))) {
		t.Fatalf("trust bundle entry %+v", tb)
	}
	rep, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	if last := rep.GetChanges()[len(rep.GetChanges())-1]; last.GetId() != state.TrustBundleID ||
		last.GetStatus() != brokerlocal.OutcomeAppliedLocally {
		t.Fatalf("report %v", last)
	}
	// Re-pinning the same bundle changes nothing; a new one logs both hashes.
	if err := e.st.PinTrustBundle([]byte("bundle")); err != nil {
		t.Fatal(err)
	}
	if err := e.st.PinTrustBundle([]byte("bundle2")); err != nil {
		t.Fatal(err)
	}
	log, _ = e.st.ChangeLog(0)
	if len(log) != 5 || !bytes.Equal(log[4].PrevDigest, grant.TrustBundleHash([]byte("bundle"))) {
		t.Fatalf("re-pin %+v", log)
	}
	// A signed export verifies offline; an edited one doesn't.
	ex, err := e.st.ExportChangeLog(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if n, _, err := state.VerifyChangeLogExport(ex, idPub); err != nil || n != 5 {
		t.Fatalf("export: %d %v", n, err)
	}
	ex.Entries[1] = ex.Entries[2]
	if _, _, err := state.VerifyChangeLogExport(ex, idPub); err == nil {
		t.Fatal("an edited export verified")
	}
	// Removing an entry breaks the chain.
	if err := e.store.Update(func(tx *store.Tx) error { _, err := tx.Truncate(store.ChangeLog, 2); return err }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.VerifyChangeLog(idPub); err == nil {
		t.Fatal("a truncated change log verified")
	}
}

// A keyset the gateway rotates is a change log entry with both hashes and its alert; a rejected one is a refusal.
func TestLogKeyset(t *testing.T) {
	e := newEnv(t)
	prev, next := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if err := e.st.LogKeyset(prev, next, "keyset_rotation_early"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.LogKeyset(next, nil, "keyset_rejected"); err != nil {
		t.Fatal(err)
	}
	log, err := e.st.ChangeLog(0)
	if err != nil || len(log) < 2 {
		t.Fatalf("log %+v %v", log, err)
	}
	a, r := log[len(log)-2], log[len(log)-1]
	if a.Source != state.SourceTunnel || a.Kind != brokerlocal.KindSettings || a.ID != state.KeysetID ||
		a.Outcome != brokerlocal.OutcomeApplied || a.Code != "keyset_rotation_early" ||
		!bytes.Equal(a.PrevDigest, prev) || !bytes.Equal(a.NewDigest, next) {
		t.Fatalf("applied %+v", a)
	}
	if r.Outcome != brokerlocal.OutcomeRefused || r.Code != "keyset_rejected" || !bytes.Equal(r.NewDigest, next) {
		t.Fatalf("refused %+v", r)
	}
}
