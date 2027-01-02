package outbound_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"maps"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	pooltest "viakelso.com/kelso/conformance/pool"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/netguard"
)

func (w *mailWorld) admission(t *testing.T, rules []brokerlocal.SignInServers) {
	t.Helper()
	n, err := w.reg.HostListNumber()
	must(t, err)
	_, err = w.reg.SetSignInServers(rules, n)
	must(t, err)
}

func (w *mailWorld) reopen(t *testing.T, now func() time.Time) {
	t.Helper()
	w.mail.Close()
	w.out.CloseIdle()
	must(t, w.st.Close())
	opts := w.storeOptions
	opts.Create = false
	st, err := store.Open(w.ctx, opts)
	must(t, err)
	must(t, st.CatchUp(w.ctx, store.Standing{}, false))
	t.Cleanup(func() { _ = st.Close() })
	out, err := outbound.New(outbound.Config{Dialer: dialer(w.env, nil), RootCAs: w.env.CA.Pool}, st)
	must(t, err)
	t.Cleanup(out.CloseIdle)
	ms, err := state.EmbeddedManifests()
	must(t, err)
	config := state.Config{Store: st, Manifests: ms, Workspace: workspace, BrokerID: w.brokerID, Now: now, Sealing: w.key, Prober: out, Signer: w.brokerSigner, Limits: w.limits}
	w.setup(&config)
	s, err := state.New(w.ctx, config)
	must(t, err)
	m, err := oauth.New(oauth.Config{State: s, BrokerID: w.brokerID, Apps: w.apps.Of(managingApp), Now: now, RedirectURI: redirectURI, HTTP: w.env.Client()})
	must(t, err)
	out.SetPermits(s)
	out.SetRefresher(m)
	s.SetRenewer(m.Prepare)
	w.mail.SetPermit(s.Permit)
	w.st, w.state, w.out, w.oauth = st, s, out, m
}

func TestMailStagingSessionConformance(t *testing.T) {
	pooltest.RunSealedStaging(t, func(t *testing.T) pooltest.InputTarget { return mailInputTarget(t, false).InputTarget })
	pooltest.RunConfiguredStaging(t, func(t *testing.T) pooltest.ConfiguredInputTarget { return mailInputTarget(t, true) })
}

func mailInputTarget(t *testing.T, configurable bool) pooltest.ConfiguredInputTarget {
	clock := testkit.NewClock(time.Now())
	w := stagedMailWorld(t, false, clock.Now)
	a := w.action(t, "cse_mail_conformance", true)
	if configurable {
		a.StagingInput.Config["imap_host"] = "localhost"
		w.dialer.Resolver = netguard.StaticResolver{"mail.example.test": {netip.MustParseAddr("127.0.0.1")}, "localhost": {netip.MustParseAddr("127.0.0.1")}}
		w.admission(t, []brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInList, Servers: []string{"imap://localhost:" + w.config["imap_port"], "imap://mail.example.test:" + w.config["imap_port"]}}})
	}
	begun := map[string]*brokerv1.StagingResult{}
	submits := map[string]*brokerv1.CredentialAction{}
	decision := func(r *brokerv1.StagingResult, err error) pooltest.InputDecision {
		t.Helper()
		if err != nil {
			canary.AssertAbsent(t, "mail input refusal", []byte(err.Error()))
			return pooltest.InputDecision{Status: "refused", Code: grant.RefusalCode(err)}
		}
		canary.AssertAbsent(t, "mail input result", []byte(r.String()))
		return pooltest.InputDecision{Generation: r.Generation, Deadline: r.DeadlineMs, Status: r.Status, Code: r.Code, TriesLeft: r.GetInput().GetTriesLeft(), Number: r.GetInput().GetNumber()}
	}
	return pooltest.ConfiguredInputTarget{CorrectServer: func() { a.StagingInput.Config["imap_host"] = "mail.example.test" }, InputTarget: pooltest.InputTarget{
		Prepare: func(id string) pooltest.InputDecision {
			a.StagingInput.TryId = id
			r, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(a), a)
			if err == nil {
				begun[id] = r
			}
			return decision(r, err)
		},
		Submit: func(id string, valid bool) pooltest.InputDecision {
			if submits[id] == nil {
				secret := canary.New("mistyped-mail")
				if valid {
					secret = w.srv.Password
				}
				submits[id] = sealInput(t, w.hostWorld, w.key, a, begun[id], secret)
			}
			r := submits[id]
			return decision(w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(r), r))
		},
		Restart: func() { w.reopen(t, clock.Now) }, Advance: func(d time.Duration) { clock.Advance(d) },
		Live: func() bool {
			c, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
			if err == nil {
				c.Secret.Clear()
				return true
			}
			if !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrRetired) {
				t.Fatal(err)
			}
			return false
		},
	}}
}

func TestMailFormCanCorrectServersWithoutChangingTheLiveConnection(t *testing.T) {
	w := stagedMailWorld(t, false, nil)
	a := w.action(t, "cse_mail_correct", false)
	good := maps.Clone(a.StagingInput.Config)
	a.StagingInput.Config["login"] = "mistyped@example.test"
	a.StagingInput.Config["imap_host"] = "localhost"
	w.dialer.Resolver = netguard.StaticResolver{"mail.example.test": {netip.MustParseAddr("127.0.0.1")}, "localhost": {netip.MustParseAddr("127.0.0.1")}}
	w.admission(t, []brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInList, Servers: []string{"imap://localhost:" + w.config["imap_port"], "imap://mail.example.test:" + w.config["imap_port"], "submission://mail.example.test:" + w.config["smtp_port"]}}})
	begin := stagedResult(t, w.stagingCall(a), "begun")
	bad := sealInput(t, w.hostWorld, w.key, a, begin, w.srv.Password)
	retry := stagedResult(t, w.stagingCall(bad), "retry")
	if retry.Code != "credentials_rejected" || retry.FailurePart != "reading" || retry.Input.TriesLeft != 4 {
		t.Fatalf("mistyped login: %s", retry)
	}
	n := w.dials.Load()
	stagedResult(t, w.stagingCall(bad), "retry")
	if w.dials.Load() != n {
		t.Fatal("a repeated failure signed in again")
	}
	a.StagingInput.TryId = "corrected"
	a.StagingInput.Config = good
	corrected := stagedResult(t, w.stagingCall(a), "begun")
	if corrected.Generation != begin.Generation || corrected.DeadlineMs != begin.DeadlineMs || bytes.Equal(corrected.Input.Number, begin.Input.Number) || corrected.Input.TriesLeft != 4 {
		t.Fatal("correction reset the attempt or reused a seal target")
	}
	changed := proto.Clone(a).(*brokerv1.CredentialAction)
	changed.StagingInput.Config["imap_tls"] = "starttls"
	if got := w.stagingCall(changed); got.Refusal != grant.RefusalBindingMismatch {
		t.Fatalf("changed prepared form: %s", got.Refusal)
	}
	submit := sealInput(t, w.hostWorld, w.key, a, corrected, w.srv.Password)
	tampered := proto.Clone(submit).(*brokerv1.CredentialAction)
	tampered.StagingInput.Config["login"] = "another@example.test"
	if got := w.stagingCall(tampered); got.Refusal != brokerlocal.CodeEntryEnded {
		t.Fatalf("entry for another login: %s", got.Refusal)
	}
	if w.dials.Load() != n {
		t.Fatal("form refusal reached the service")
	}
	stagedResult(t, w.stagingCall(submit), "staged")
	rec, _, err := w.state.Record(a.Staging.Connection)
	must(t, err)
	if rec.Config["imap_host"] != "placeholder.example.test" || rec.Config["login"] != "not-configured" {
		t.Fatal("staging changed the live form")
	}
	w.reopen(t, nil)
	activated, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(inputNext(submit, grant.OpStagingActivate)), inputNext(submit, grant.OpStagingActivate))
	must(t, err)
	if activated.Status != "activated" {
		t.Fatalf("activation after restart: %s", activated)
	}
	must(t, w.list(t, activated.Connection))
}

func TestMailAdmissionRefusalsPrepareNoEntryAndSpendNoTry(t *testing.T) {
	for _, kind := range []string{"closed", "private-not-listed", "other port", "dns", "invalid", "forbidden", "tls", "port", "pin", "folders", "login", "userinfo"} {
		t.Run(kind, func(t *testing.T) {
			w := stagedMailWorld(t, false, nil)
			a := w.action(t, "cse_mail_preflight", false)
			want := "destination_not_admitted"
			switch kind {
			case "closed":
				w.admission(t, nil)
			case "private-not-listed":
				w.admission(t, []brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInPublic}})
				want = brokerlocal.CodeEndpointUnreachable // as if it didn't exist
			case "other port": // the same answer whether the name exists or not: nothing is looked up
				w.admission(t, []brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInPublic}})
				w.dialer.Resolver = netguard.StaticResolver{}
				a.StagingInput.Config["smtp_port"] = "2525"
			case "dns":
				w.dialer.Resolver = netguard.StaticResolver{}
				want = brokerlocal.CodeEndpointUnreachable
			case "invalid":
				a.StagingInput.Config["smtp_login"] = "separate@example.test"
				want = "input_invalid"
			case "tls":
				a.StagingInput.Config["imap_tls"] = "plaintext"
				want = "input_invalid"
			case "port":
				a.StagingInput.Config["imap_port"] = "0"
				want = "input_invalid"
			case "pin":
				a.StagingInput.Config["tls_pin"] = "untrusted"
				want = "input_invalid"
			case "folders":
				a.StagingInput.Config["folders"] = "*"
				want = "input_invalid"
			case "login":
				a.StagingInput.Config["login"] = "person\r\n"
				want = "input_invalid"
			case "userinfo":
				a.StagingInput.Config["imap_host"] = "person@elsewhere.test"
				want = "input_invalid"
			case "forbidden":
				a.StagingInput.Config["imap_host"] = "169.254.169.254"
				want = brokerlocal.CodeEndpointUnreachable
				w.admission(t, []brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInPublic}})
			}
			if got := w.stagingCall(a); got.Refusal != want || got.Staging != nil {
				t.Fatalf("preflight %s: %s", kind, got.Refusal)
			}
			if w.dials.Load() != 0 {
				t.Fatal("preflight sent a connection to the service")
			}
			// Correcting preflight form/admission must reuse the durable session, without a spent service try.
			w.dialer.Resolver = netguard.StaticResolver{"mail.example.test": {netip.MustParseAddr("127.0.0.1")}}
			a.StagingInput.Config = maps.Clone(w.config)
			w.admission(t, []brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInList, Servers: []string{"imap://mail.example.test:" + w.config["imap_port"], "submission://mail.example.test:" + w.config["smtp_port"]}}})
			begin := stagedResult(t, w.stagingCall(a), "begun")
			if begin.Input.TriesLeft != 5 || len(begin.Input.Number) == 0 {
				t.Fatal("preflight spent a service try")
			}
		})
	}
}

func TestMailProbeClassifiesReadingSendingAndCertificateFailures(t *testing.T) {
	for _, kind := range []string{"reading", "sending", "certificate"} {
		t.Run(kind, func(t *testing.T) {
			w := stagedMailWorldOptions(t, fakes.MailOptions{RejectSMTPAuth: kind == "sending"}, nil)
			if kind == "certificate" {
				w.roots = x509.NewCertPool()
				w.reopen(t, nil)
			}
			a := w.action(t, "cse_mail_failure", false)
			begin, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(a), a)
			must(t, err)
			secret := w.srv.Password
			if kind == "reading" {
				secret = canary.New("wrong-mail")
			}
			submit := sealInput(t, w.hostWorld, w.key, a, begin, secret)
			r, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(submit), submit)
			must(t, err)
			code, part, left := "credentials_rejected", kind, uint32(4)
			if kind == "certificate" {
				code, part, left = "certificate_invalid", "reading", 5
			}
			if r.Status != "retry" || r.Code != code || r.FailurePart != part || r.GetInput().GetTriesLeft() != left {
				t.Fatalf("classified failure: %s", r)
			}
			n := w.dials.Load()
			w.reopen(t, nil)
			again, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(submit), submit)
			must(t, err)
			if again.FailurePart != part || again.Code != code || w.dials.Load() != n {
				t.Fatal("repeated failure lost its part or reprobed")
			}
			if len(w.srv.Sent()) != 0 {
				t.Fatal("probe sent a message")
			}
			canary.AssertAbsent(t, "mail refusal", []byte(r.String()))
		})
	}
}
