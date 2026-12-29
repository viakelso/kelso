package admin_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// fakeHandOffs keeps the hand-offs the admin opens (authn's own tests cover the ceremony).
type fakeHandOffs struct {
	st      []byte
	summary string
	exp     time.Time
	cred    json.RawMessage
}

func (f *fakeHandOffs) OpenConnectionHandOff(_ context.Context, _ core.Principal, st []byte, summary string, exp time.Time) (core.ConfirmationHandOffStatus, error) {
	f.st, f.summary, f.exp = bytes.Clone(st), summary, exp
	return core.ConfirmationHandOffStatus{ChallengeID: "chl_handoff", Status: core.HandOffPending, ExpiresAt: exp}, nil
}

func (f *fakeHandOffs) ConnectionHandOffStatus(_ context.Context, _ core.Principal, id string) (core.ConfirmationHandOffStatus, error) {
	if id != "chl_handoff" {
		return core.ConfirmationHandOffStatus{}, kelso.New(problem.NotFound, "hand-off")
	}
	if f.cred != nil {
		return core.ConfirmationHandOffStatus{ChallengeID: id, Status: core.HandOffCompleted, ExpiresAt: f.exp, Credential: f.cred}, nil
	}
	return core.ConfirmationHandOffStatus{ChallengeID: id, Status: core.HandOffPending, ExpiresAt: f.exp}, nil
}

func (f *fakeHandOffs) ConnectionHandOff(context.Context, core.Principal, string) (core.ConfirmationHandOff, error) {
	return core.ConfirmationHandOff{}, kelso.New(problem.NotFound, "hand-off")
}

func (f *fakeHandOffs) CompleteConnectionHandOff(context.Context, core.Principal, string, json.RawMessage, core.ClientInfo) error {
	return kelso.New(problem.NotFound, "hand-off")
}

// An owner hands a statement from the confirmation route to the browser (28 Owner confirmations from the CLI): the
// gateway keeps only a statement for this workspace, unexpired, naming an active broker, for an owner; the poll returns
// the deposited assertion, with which the create succeeds.
func TestConfirmationHandOff(t *testing.T) {
	ho := &fakeHandOffs{}
	w2 := newConfirmWorldWith(t, func(cfg *admin.Config) { cfg.HandOffs = ho })
	open := func(ctx context.Context, st string) error {
		_, err := w2.admin.OpenConnectionConfirmationHandOff(ctx, gen.OpenConnectionConfirmationHandOffRequestObject{
			Body: &gen.OpenConnectionConfirmationHandOffJSONRequestBody{Statement: st}})
		return err
	}
	c, st := w2.prepare(jiraBody("jira-dc", serverHost))
	adminOnly := core.WithPrincipal(w2.ctx, core.Principal{Workspace: w2.wsp, ID: w2.owner, Kind: ids.KindUser, Roles: []string{"admin"}, Scopes: roleScopes("admin"),
		Chain: core.Chain{IDs: []core.PrincipalID{w2.owner}}})
	if err := open(adminOnly, c.Statement); kelso.CodeOf(err) != problem.LevelRequired {
		t.Fatalf("an admin who isn't the owner: %v", err)
	}
	// The statement isn't signed until the assertion, so a malformed one is what open refuses here; a cut one never
	// decodes (a flipped bit inside a string could still be a well-formed statement).
	for name, bad := range map[string]string{
		"not base64": "%%%",
		"empty":      "",
		"truncated":  base64.RawURLEncoding.EncodeToString(st[:len(st)-1]),
	} {
		if err := open(w2.as(), bad); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	// A well-formed statement for another workspace, or another broker, isn't kept either.
	for name, edit := range map[string]func(*brokerlocal.ConnectionStatement){
		"another workspace": func(s *brokerlocal.ConnectionStatement) { s.Wsp = "wsp_01jotherotherotherotherot1" },
		"another broker":    func(s *brokerlocal.ConnectionStatement) { s.Brk = "brk_01jotherotherotherotherot1" },
	} {
		x, _ := brokerlocal.DecodeStatement(st)
		edit(&x)
		raw, err := brokerlocal.MarshalStatement(x)
		if err != nil {
			t.Fatal(err)
		}
		if err := open(w2.as(), base64.RawURLEncoding.EncodeToString(raw)); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	if ho.st != nil {
		t.Fatal("a refused statement reached the hand-offs")
	}
	if err := open(w2.as(), c.Statement); err != nil {
		t.Fatal(err)
	}
	stmt, _ := brokerlocal.DecodeStatement(st)
	if !bytes.Equal(ho.st, st) || ho.summary != "Confirm connection jira-dc (atlassian)" || ho.exp.Unix() != int64(stmt.Exp) {
		t.Fatalf("kept %q until %v", ho.summary, ho.exp)
	}
	poll := func() gen.ConfirmationHandOffStatus {
		t.Helper()
		res, err := w2.admin.GetConnectionConfirmationHandOff(w2.as(), gen.GetConnectionConfirmationHandOffRequestObject{ChallengeId: "chl_handoff"})
		if err != nil {
			t.Fatal(err)
		}
		return gen.ConfirmationHandOffStatus(res.(gen.GetConnectionConfirmationHandOff200JSONResponse))
	}
	if s := poll(); s.Status != gen.ConfirmationHandOffStatusStatusPending || s.Credential != nil {
		t.Fatalf("pending %+v", s)
	}
	ho.cred, _ = json.Marshal(credential(w2.key.Assert(brokerlocal.ConfirmationChallenge(st))))
	s := poll()
	if s.Status != gen.ConfirmationHandOffStatusStatusCompleted || s.Credential == nil {
		t.Fatalf("completed %+v", s)
	}
	body := jiraBody("jira-dc", serverHost)
	body.Confirmation = &gen.ConnectionConfirmationProof{Statement: c.Statement, Credential: *s.Credential}
	if got, err := w2.createJira(body); err != nil || got.Id != c.ConnectionId {
		t.Fatalf("create with the handed-off assertion: %+v %v", got, err)
	}

	// An expired statement isn't kept.
	c, _ = w2.prepare(jiraBody("jira-dc-2", serverHost))
	w2.clock.Advance(admin.ConfirmationLifetime)
	if err := open(w2.as(), c.Statement); refusal(err) != brokerlocal.CodeConfirmationInvalid {
		t.Fatalf("an expired statement: %v", err)
	}
}
