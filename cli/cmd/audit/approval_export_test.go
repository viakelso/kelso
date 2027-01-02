package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/evidence"
)

const (
	upApr = "apr_01upstreamapproval000000"
	upCID = "cch_01upstreamchallenge00000"
	alice = "usr_alice"
	aSub  = "alice-subject"
)

// upstreamFixture is a log with the provider's client recorded, alice linked, and the provider key seen (each
// optional through its flags), ready for a decision.
type upstreamFixture struct {
	l       *audittest.Log
	p       audittest.Provider
	pk      audittest.Passkey
	st      []byte
	created time.Time
	auth    time.Time
}

type fixtureOpts struct {
	noClient, noLink, noKeySeen, floorPasskey bool
	floor                                     bool // the statement is a floor action's
}

func newUpstreamFixture(t *testing.T, o fixtureOpts) *upstreamFixture {
	t.Helper()
	f := &upstreamFixture{l: audittest.New(t), p: audittest.NewProvider(t, "k1"), pk: audittest.NewPasskey(t)}
	f.pk.Register(f.l, alice)
	floor := "off"
	if o.floorPasskey {
		floor = "on"
	}
	audittest.ConfirmationsChanged(f.l, audit.MethodUpstream, floor)
	if !o.noClient {
		audittest.IdPChanged(f.l, audittest.ClientID)
	}
	if !o.noLink {
		audittest.Link(f.l, alice, aSub)
	}
	if !o.noKeySeen {
		f.p.KeySeen(t, f.l)
	}
	f.l.AppendN(2)
	now := f.l.Clock()
	f.st = audittest.UpstreamStatement(t, f.l.Workspace, upApr, now)
	if o.floor {
		f.st = audittest.FloorStatement(t, f.l.Workspace, upApr, now)
	}
	f.created, f.auth = now.Add(time.Second), now.Add(2*time.Second)
	return f
}

func (f *upstreamFixture) token(c audittest.Claims) string {
	return f.p.Token(f.st, upCID, aSub, f.auth, c)
}

func (f *upstreamFixture) upstreamOnly(t *testing.T, idt string) []byte {
	t.Helper()
	u := audittest.UpstreamEvidence(f.st, alice, upCID, aSub, idt)
	return audittest.EncodeSet(t, evidence.DecisionEvidence{{Upstream: &u}})
}

func (f *upstreamFixture) decide(ev []byte, d audittest.UpstreamDecision) {
	if d.Challenge == "" {
		d.Challenge = upCID
	}
	if d.Created.IsZero() {
		d.Created = f.created
	}
	audittest.DecideUpstream(f.l, upApr, alice, f.st, ev, d)
}

func (f *upstreamFixture) verify(t *testing.T, opts audit.ExportOptions) (audit.ApprovalResult, error) {
	t.Helper()
	f.l.AppendN(1)
	f.l.Checkpoint()
	var buf bytes.Buffer
	f.l.Export(&buf, 1)
	return audit.VerifyApprovalExport(context.Background(), &buf, pinned(t, f.l), &config.AuditState{}, upApr, opts)
}

func TestVerifyApprovalExportUpstream(t *testing.T) {
	f := newUpstreamFixture(t, fixtureOpts{})
	f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
	res, err := f.verify(t, audit.ExportOptions{})
	if err != nil || !res.OK || len(res.Decisions) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	d := res.Decisions[0]
	if d.Method != audit.MethodUpstream || d.Upstream == nil || d.Upstream.Subject != aSub || d.Upstream.Client != audittest.ClientID ||
		d.Upstream.KeySeen == 0 || d.Upstream.Linked == 0 || d.Upstream.Thumbprint != f.p.Thumbprint(t) || d.Passkey != 0 {
		t.Fatalf("%+v %+v", d, d.Upstream)
	}
	if !slicesContain(res.Notes, "only as good as the provider key") {
		t.Fatalf("notes %v", res.Notes)
	}
}

func slicesContain(notes []string, part string) bool {
	for _, n := range notes {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

// A passkey decision verifies from an export exactly as from its evidence document.
func TestVerifyApprovalExportPasskey(t *testing.T) {
	l := audittest.New(t)
	pk := audittest.NewPasskey(t)
	pk.Register(l, alice)
	st := audittest.Statement(t, l.Workspace, apr)
	pk.Decide(l, apr, alice, st, pk.Assert(t, st, alice))
	l.Checkpoint()
	var buf bytes.Buffer
	l.Export(&buf, 1)
	res, err := audit.VerifyApprovalExport(context.Background(), &buf, pinned(t, l), nil, apr, audit.ExportOptions{})
	if err != nil || !res.OK || len(res.Decisions) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	d := res.Decisions[0]
	if d.Method != audit.MethodPasskey || d.Passkey != 1 || !d.UV || d.Credential != pk.CredID() || d.Upstream != nil {
		t.Fatalf("%+v", d)
	}
	// And from the gateway's evidence document as before.
	srv := audittest.NewServer(l)
	r, _, err := audit.VerifyApproval(context.Background(), srv.Source(), pinned(t, l), &config.AuditState{}, apr)
	if err != nil || !r.OK || r.Decisions[0].Method != audit.MethodPasskey {
		t.Fatalf("%+v %v", r, err)
	}
}

// An answer to a service's question is checked as an approval is, from an export and from the gateway, and shows what was chosen.
func TestVerifyApprovalServiceAnswer(t *testing.T) {
	for _, tc := range []struct {
		name, recorded string
		forged, ok     bool
	}{{"as signed", evidence.DecisionAnswer, false, true}, {"recorded as an approval", evidence.DecisionApprove, false, false}, {"signed by another key", evidence.DecisionAnswer, true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			l := audittest.New(t)
			pk, signer := audittest.NewPasskey(t), audittest.NewPasskey(t)
			pk.Register(l, alice)
			if !tc.forged {
				signer = pk
			}
			st := audittest.Answer(t, l.Workspace, apr, evidence.AnswerChoice(2))
			signer.DecideAs(l, tc.recorded, apr, alice, st, signer.Assert(t, st, alice))
			l.Checkpoint()
			var buf bytes.Buffer
			l.Export(&buf, 1)
			exported, err := audit.VerifyApprovalExport(context.Background(), &buf, pinned(t, l), nil, apr, audit.ExportOptions{})
			online, _, err2 := audit.VerifyApproval(context.Background(), audittest.NewServer(l).Source(), pinned(t, l), &config.AuditState{}, apr)
			for _, got := range []struct {
				audit.ApprovalResult
				error
			}{{exported, err}, {online, err2}} {
				if (got.error == nil && got.OK) != tc.ok {
					t.Fatalf("%+v %v", got.ApprovalResult, got.error)
				}
				if tc.ok && (got.Decisions[0].Decision != "answer" || !slices.Equal(got.Decisions[0].ServiceAnswers, []string{"choice 2"})) {
					t.Fatalf("%+v", got.Decisions[0])
				}
			}
		})
	}
}

func TestVerifyApprovalExportFloor(t *testing.T) {
	both := func(f *upstreamFixture, t *testing.T) []byte {
		u := audittest.UpstreamEvidence(f.st, alice, upCID, aSub, f.token(audittest.Claims{}))
		w := f.pk.AssertEvidence(t, f.st, alice)
		return audittest.EncodeSet(t, evidence.DecisionEvidence{{Upstream: &u}, {WebAuthn: &w}})
	}
	t.Run("both evidences", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{floorPasskey: true, floor: true})
		f.decide(both(f, t), audittest.UpstreamDecision{Floor: true, Cred: f.pk.CredID()})
		res, err := f.verify(t, audit.ExportOptions{})
		if err != nil || !res.OK || res.Decisions[0].Method != audit.MethodBoth || res.Decisions[0].Passkey != 1 ||
			res.Decisions[0].Upstream == nil || !res.Decisions[0].Floor {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("upstream alone", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{floorPasskey: true, floor: true})
		f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{Floor: true})
		wantReason(t, f, evidence.ReasonFloorEvidence)
	})
	t.Run("passkey alone", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{floorPasskey: true, floor: true})
		w := f.pk.AssertEvidence(t, f.st, alice)
		f.decide(audittest.EncodeSet(t, evidence.DecisionEvidence{{WebAuthn: &w}}), audittest.UpstreamDecision{Floor: true})
		wantReason(t, f, evidence.ReasonFloorEvidence)
	})
	t.Run("not a floor action", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{floorPasskey: true})
		f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
		if res, err := f.verify(t, audit.ExportOptions{}); err != nil || !res.OK {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("floor passkey off", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{floor: true})
		f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{Floor: true})
		if res, err := f.verify(t, audit.ExportOptions{}); err != nil || !res.OK {
			t.Fatalf("%+v %v", res, err)
		}
	})
}

func wantReason(t *testing.T, f *upstreamFixture, want evidence.UpstreamReason) {
	t.Helper()
	_, err := f.verify(t, audit.ExportOptions{})
	if !errors.Is(err, audit.ErrApproval) || evidence.UpstreamReasonOf(err) != want {
		t.Fatalf("got %v, want reason %s", err, want)
	}
}

func TestVerifyApprovalExportRefusals(t *testing.T) {
	skew := int64(evidence.UpstreamMaxSkew / time.Second)
	cases := []struct {
		name   string
		opts   fixtureOpts
		build  func(t *testing.T, f *upstreamFixture)
		reason evidence.UpstreamReason
	}{
		{"tampered idt", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			idt := f.token(audittest.Claims{})
			parts := strings.Split(idt, ".")
			other := strings.Split(f.token(audittest.Claims{AMR: []string{"pwd"}}), ".")
			f.decide(f.upstreamOnly(t, parts[0]+"."+other[1]+"."+parts[2]), audittest.UpstreamDecision{})
		}, evidence.ReasonSignature},
		{"nonce for another statement", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			ost := audittest.UpstreamStatement(t, f.l.Workspace, upApr+"9", f.created)
			n := evidence.UpstreamNonce(evidence.UpstreamPurposeApproval, upCID, evidence.Challenge(ost))
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{Nonce: n})), audittest.UpstreamDecision{})
		}, evidence.ReasonNonce},
		{"auth_time before the challenge", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			// The statement was built long before the challenge: only the challenge refuses the sign-in.
			f.st = audittest.UpstreamStatement(t, f.l.Workspace, upApr, f.created.Add(-time.Hour))
			at := f.created.Unix() - skew - 1
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{AuthTime: at, Iat: at + 1})), audittest.UpstreamDecision{})
		}, evidence.ReasonAuthTimeChallenge},
		{"auth_time before the statement", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			at := f.created.Unix() - skew - 30
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{AuthTime: at, Iat: at + 1})),
				audittest.UpstreamDecision{Created: f.created.Add(-time.Hour)})
		}, evidence.ReasonAuthTimeStatement},
		{"sub of no link", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			u := audittest.UpstreamEvidence(f.st, alice, upCID, "mallory", f.p.Token(f.st, upCID, "mallory", f.auth, audittest.Claims{}))
			f.decide(audittest.EncodeSet(t, evidence.DecisionEvidence{{Upstream: &u}}), audittest.UpstreamDecision{})
		}, evidence.ReasonLinkUnknown},
		{"token sub isn't the evidence's", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{Sub: "mallory"})), audittest.UpstreamDecision{})
		}, evidence.ReasonSubject},
		{"unlinked before the decision", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			audittest.Unlink(f.l, alice, aSub)
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
		}, evidence.ReasonLinkUnknown},
		{"linked only after the decision", fixtureOpts{noLink: true}, func(t *testing.T, f *upstreamFixture) {
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
			audittest.Link(f.l, alice, aSub)
		}, evidence.ReasonLinkUnknown},
		{"key the log never saw", fixtureOpts{noKeySeen: true}, func(t *testing.T, f *upstreamFixture) {
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
		}, evidence.ReasonKeyUnknown},
		{"key seen only after the decision", fixtureOpts{noKeySeen: true}, func(t *testing.T, f *upstreamFixture) {
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
			f.p.KeySeen(t, f.l)
		}, evidence.ReasonKeyUnknown},
		{"another key under the same kid", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			evil := audittest.NewProvider(t, f.p.Kid)
			f.decide(f.upstreamOnly(t, evil.Token(f.st, upCID, aSub, f.auth, audittest.Claims{})), audittest.UpstreamDecision{})
		}, evidence.ReasonSignature},
		{"no client recorded", fixtureOpts{noClient: true}, func(t *testing.T, f *upstreamFixture) {
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
		}, evidence.ReasonClientUnknown},
		{"token for another client", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{Aud: "other-client"})), audittest.UpstreamDecision{})
		}, evidence.ReasonAudience},
		{"challenge creation unrecorded", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			ev := f.upstreamOnly(t, f.token(audittest.Claims{}))
			audittest.DecideUpstream(f.l, upApr, alice, f.st, ev, audittest.UpstreamDecision{Challenge: upCID})
		}, evidence.ReasonChallengeUnrecorded},
		{"evidence of another challenge than the entry's", fixtureOpts{}, func(t *testing.T, f *upstreamFixture) {
			f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{Challenge: "cch_01other"})
		}, evidence.ReasonDecisionMismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newUpstreamFixture(t, c.opts)
			c.build(t, f)
			wantReason(t, f, c.reason)
		})
	}
}

func TestVerifyApprovalExportTampered(t *testing.T) {
	f := newUpstreamFixture(t, fixtureOpts{})
	f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
	f.l.Checkpoint()
	var buf bytes.Buffer
	f.l.Export(&buf, 1)
	b := bytes.Replace(buf.Bytes(), []byte(aSub), []byte("mallory-sub!!"), 1)
	_, err := audit.VerifyApprovalExport(context.Background(), bytes.NewReader(b), pinned(t, f.l), nil, upApr, audit.ExportOptions{})
	if !errors.Is(err, audit.ErrApproval) || !strings.Contains(err.Error(), "export doesn't verify") {
		t.Fatalf("got %v", err)
	}
	if _, err := audit.VerifyApprovalExport(context.Background(), bytes.NewReader(buf.Bytes()), pinned(t, f.l), nil, "apr_none",
		audit.ExportOptions{}); !errors.Is(err, audit.ErrApproval) {
		t.Fatalf("approval missing: %v", err)
	}
}

func TestVerifyApprovalExportCheckJWKS(t *testing.T) {
	for _, published := range []bool{true, false} {
		f := newUpstreamFixture(t, fixtureOpts{})
		f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
		var asked string
		res, err := f.verify(t, audit.ExportOptions{CheckJWKS: func(_ context.Context, uri string) ([]byte, error) {
			asked = uri
			if published {
				return f.p.JWKS(), nil
			}
			return audittest.NewProvider(t, "k2").JWKS(), nil
		}})
		u := res.Decisions
		if err != nil || !res.OK || asked != audittest.JWKSURI || u[0].Upstream.Published == nil || *u[0].Upstream.Published != published {
			t.Fatalf("%v: %+v %v", published, res, err)
		}
		if !published && !slicesContain(res.Notes, "no longer publishes") {
			t.Fatalf("notes %v", res.Notes)
		}
	}
	f := newUpstreamFixture(t, fixtureOpts{})
	f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
	if _, err := f.verify(t, audit.ExportOptions{CheckJWKS: func(context.Context, string) ([]byte, error) {
		return nil, errors.New("unreachable")
	}}); err == nil {
		t.Fatal("an unreachable provider passed --check-jwks")
	}
}

// The gateway's evidence document doesn't carry what an upstream decision rests on: online verification says to use
// an export instead of failing on the assertion.
func TestVerifyApprovalOnlineUpstream(t *testing.T) {
	f := newUpstreamFixture(t, fixtureOpts{})
	f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
	f.l.Checkpoint()
	srv := audittest.NewServer(f.l)
	_, _, err := audit.VerifyApproval(context.Background(), srv.Source(), pinned(t, f.l), &config.AuditState{}, upApr)
	if !errors.Is(err, audit.ErrUpstreamNeedsExport) {
		t.Fatalf("got %v", err)
	}
	// Withheld evidence isn't a decision that doesn't verify, and the gateway doesn't say how it was confirmed.
	doc, ok := audittest.Evidence(f.l, f.l.Checkpoint(), upApr)
	if !ok {
		t.Fatal("no evidence document")
	}
	raw, _ := json.Marshal(doc)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	d := m["decisions"].([]any)[0].(map[string]any)
	d["evidence"] = ""
	entry := d["entry"].(map[string]any)
	delete(entry["entry"].(map[string]any), "evidence")
	delete(entry, "salt")
	entry["redacted"] = true
	raw, _ = json.Marshal(m)
	if _, err := audit.VerifyApprovalFile(raw, pinned(t, f.l), nil, upApr); !errors.Is(err, audit.ErrEvidenceWithheld) || errors.Is(err, audit.ErrApproval) {
		t.Fatalf("withheld evidence: %v", err)
	}
}
