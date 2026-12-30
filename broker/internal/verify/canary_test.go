package verify_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
)

// The canary test at the protocol level (06 Messages): with canary secrets in every slot of the store, every frame
// the broker's state and verification code produce (ExecResult with each status, CredentialResult, ChangeOutcome,
// StateReport, Hello's digests and manifests), every response body, the receipt log and the change log are
// serialised, and no secret appears in any of them in any encoding (raw, base64, base64url, hex, URL-encoded).
func TestCanaryEveryFrame(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	appSecret := canary.ClientSecret("frames-app")
	oauthTok := canary.GitHubOAuth("frames-oauth")
	refresh := canary.Refresh("frames-refresh")
	sealedTok := canary.GitHubPAT("frames-sealed")
	h.prober.mu.Lock()
	h.prober.m[oauthTok] = account
	h.prober.m[sealedTok] = account
	h.prober.mu.Unlock()
	if _, err := h.state.LocalSetCredential(ctx, state.Commit{Connection: h.con, Slot: "app", Kind: store.KindApp,
		Secret: []byte(appSecret), ClientID: "Iv1.frames"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.state.CommitCredential(ctx, state.Commit{Connection: h.con, Slot: "oauth", Kind: store.KindOAuth2,
		Secret: []byte(oauthTok), Source: state.SourceTunnel}); err != nil {
		t.Fatal(err)
	}
	secrets := []string{h.secret, appSecret, oauthTok, refresh, sealedTok}

	var frames []proto.Message
	var bodies [][]byte
	run := func(res verify.Result) {
		frames = append(frames, res.Frame)
		bodies = append(bodies, res.Body)
	}
	// An OK call whose service echoes the credential in the body and headers.
	r := issueGet()
	run(h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)), r))
	// The service answers an error that echoes the credential (a 401 quoting the Authorization header).
	h.out.answer = func(_ verify.Call, s []byte) (*verify.Response, error) {
		return &verify.Response{Status: 401, Header: http.Header{"Www-Authenticate": {"Bearer " + string(s)}},
			Body: []byte(`{"message":"bad credentials: token ` + string(s) + `"}`), Injected: [][]byte{bytes.Clone(s)}}, nil
	}
	run(h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)), r))
	// Outbound failures whose causes mention the secret never reach a frame.
	h.out.answer = func(_ verify.Call, s []byte) (*verify.Response, error) {
		return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true, Err: errors.New("dial: " + string(s))}
	}
	w := commentCreate()
	wg := h.baseGrant(h.con, "github.issue.comment.create@1", w)
	wg.Cls.Eff = []grant.Effect{grant.EffectOutward}
	run(h.execHTTP(h.sign(h.gk, wg), w))
	h.out.answer = nil
	// Refusals at several steps.
	run(h.execHTTP(h.sign(h.rogue, h.baseGrant(h.con, "github.issue.get@1", r)), r))
	run(h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.repo.get@1", r)), r))
	// Credential actions: a sealed put, a check, an oauth.complete with a mismatched state.
	sealed, err := hpke.Seal(h.sealPub, workspace, h.brokerID, h.con, "default", h.destination(), []byte(sealedTok))
	if err != nil {
		t.Fatal(err)
	}
	if o := h.state.Apply(ctx, &brokerv1.ChangeProposal{ChangeId: "chg_frames", Kind: state.KindCredential, ConnectionId: h.con,
		Slot: "default", Sealed: sealed}); o != nil {
		frames = append(frames, o)
	}
	run(h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "put", Slot: "default", Change: "chg_frames"}),
		&brokerv1.CredentialAction{Op: "put", Slot: "default", ChangeId: "chg_frames"}))
	run(h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "check"}), &brokerv1.CredentialAction{Op: "check"}))
	sh := sha256.Sum256([]byte("x"))
	run(h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "oauth.complete", Slot: "default", SH: sh[:]}),
		&brokerv1.CredentialAction{Op: "oauth.complete", OauthState: "y", OauthCode: refresh}))
	// Change proposals and their outcomes, including a refused app put carrying a sealed app secret.
	appSealed, _ := hpke.Seal(h.sealPub, workspace, h.brokerID, h.con, "app", h.destination(), []byte(appSecret))
	frames = append(frames, h.state.Apply(ctx, &brokerv1.ChangeProposal{ChangeId: "chg_app", Kind: state.KindCredential,
		ConnectionId: h.con, Slot: "app", Sealed: appSealed}))
	rec, _, _ := h.state.Record(h.con)
	rec.Ceiling.Rate.RPS = 10
	frames = append(frames, h.state.Apply(ctx, &brokerv1.ChangeProposal{ChangeId: "chg_narrow", Kind: state.KindNarrow,
		ConnectionId: h.con, Object: mustMarshal(t, rec)}))
	// StateReport and the Hello fields.
	rep, err := h.state.Report()
	if err != nil {
		t.Fatal(err)
	}
	frames = append(frames, rep)
	d, _, err := h.state.Digest()
	if err != nil {
		t.Fatal(err)
	}
	frames = append(frames, &brokerv1.Hello{BrokerId: h.brokerID, StateDigest: d[:], Manifests: h.state.ManifestRefs(),
		StoreMode: "local", MaxInflight: 32})
	if len(rep.GetChanges()) == 0 {
		t.Fatal("no outcomes reported: the test is vacuous")
	}

	// Haystacks: every frame in binary and JSON form, every body, both logs.
	var hay [][]byte
	for _, f := range frames {
		b, err := proto.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		j, err := protojson.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		hay = append(hay, b, j)
	}
	hay = append(hay, bodies...)
	ex, err := h.receipts.Export(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	hay = append(hay, ex.Entries...)
	cl, err := h.state.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range cl {
		hay = append(hay, mustMarshal(t, e))
	}
	if len(ex.Entries) < 7 {
		t.Fatalf("only %d receipts: the test is vacuous", len(ex.Entries))
	}
	for _, s := range secrets {
		for _, f := range forms([]byte(s)) {
			for i, b := range hay {
				if bytes.Contains(b, f) {
					t.Fatalf("a secret leaked into serialised item %d", i)
				}
			}
		}
	}
	for i, b := range hay {
		if canary.Contains(b) {
			t.Fatalf("a canary leaked into serialised item %d", i)
		}
	}
	// The outbound really saw the secret (the test isn't vacuous).
	if c, err := h.st.Credential(ctx, h.con, "default"); err != nil || string(c.SecretUnsent()) != sealedTok {
		t.Fatalf("the sealed put didn't land: %v", err)
	}
	if !bytes.Contains(mustJSON(t, map[string]string{"s": h.secret}), []byte(canary.Marker)) {
		t.Fatal("canary helper broken")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// FuzzAccountID: no panic on any document or pointer, and a result is never empty.
func FuzzAccountID(f *testing.F) {
	f.Add([]byte(`{"id":1001,"a":[{"b":"c"}]}`), "/id", "/a/0/b", true)
	f.Add([]byte(`[]`), "/0", "", false)
	f.Fuzz(func(t *testing.T, doc []byte, p1, p2 string, lower bool) {
		id, ok := verify.AccountID(doc, []string{p1, p2}, lower)
		if ok && id == "" {
			t.Fatal("empty account id reported ok")
		}
	})
}
