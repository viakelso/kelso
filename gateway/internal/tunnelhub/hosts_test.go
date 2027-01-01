package tunnelhub_test

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	browserhostv1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/sas"
)

// testLink is the hub's part of the Link: who is at the other end, and renewal. Connect answers with the host it let in.
type testLink struct{ w *world }

func (l testLink) Connect(ctx context.Context, _ *connect.BidiStream[browserhostv1.HostFrame, browserhostv1.GatewayFrame]) error {
	id, err := l.w.hub.HostIn(l.w.wsp)(ctx)
	if err != nil {
		return err
	}
	return connect.NewError(connect.CodeAborted, errors.New("in: "+id))
}

func (testLink) Carry(context.Context, *connect.BidiStream[browserhostv1.CarryUp, browserhostv1.CarryDown]) error {
	return connect.NewError(connect.CodeUnimplemented, nil)
}

func (l testLink) RenewCertificate(ctx context.Context, req *connect.Request[browserhostv1.RenewCertificateRequest]) (*connect.Response[browserhostv1.RenewCertificateResult], error) {
	return l.w.hub.RenewHost(ctx, req)
}

func newHostWorld(t *testing.T, opts ...func(*tunnelhub.Config)) *world {
	t.Helper()
	w := newWorld(t, opts...)
	w.link = true
	w.start(opts...)
	return w
}

func (w *world) linkClient(cert *tls.Certificate) browserhostv1connect.LinkClient {
	tr := w.srv.Client().Transport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	if cert != nil {
		present(tr.TLSClientConfig, cert)
	}
	return browserhostv1connect.NewLinkClient(&http.Client{Transport: tr}, w.srv.URL, connect.WithGRPC())
}

// in reports the host the Link lets in with cert, or why it refuses.
func (w *world) in(cert *tls.Certificate) (string, error) {
	w.t.Helper()
	s := w.linkClient(cert).Connect(w.ctx)
	defer func() { _ = s.CloseResponse() }()
	_ = s.CloseRequest()
	_, err := s.Receive()
	var ce *connect.Error
	if errors.As(err, &ce) && ce.Code() == connect.CodeAborted {
		if id, ok := strings.CutPrefix(ce.Message(), "in: "); ok {
			return id, nil
		}
	}
	return "", err
}

func (w *world) renewHost(cert *tls.Certificate, csr []byte) ([]byte, error) {
	w.t.Helper()
	r, err := w.linkClient(cert).RenewCertificate(w.ctx, connect.NewRequest(&browserhostv1.RenewCertificateRequest{Csr: csr}))
	if err != nil {
		return nil, err
	}
	return r.Msg.GetCertificate(), nil
}

func (w *world) hostToken(t tunnelhub.HostToken) string {
	w.t.Helper()
	jt, err := w.hub.NewHostToken(w.ctx, w.wsp, w.owner, t, time.Hour)
	if err != nil {
		w.t.Fatal(err)
	}
	if got := time.Until(jt.ExpiresAt); got > tunnelhub.MaxHostTokenTTL {
		w.t.Errorf("a host's token lasts %v", got)
	}
	return jt.Token
}

// hostRequest is what kelso-browserd sends: its identity key and a CSR, no sealing key.
func (b *fakeBroker) hostRequest(t *testing.T, token string) *brokerv1.RegisterRequest {
	return &brokerv1.RegisterRequest{JoinToken: token, IdentityPub: b.idKey.Public().(ed25519.PublicKey), Csr: b.csr(t),
		Version: "1.0.0", BrowserHost: true}
}

func (w *world) registerHost(b *fakeBroker, token string) (*brokerv1.RegisterResult, error) {
	w.t.Helper()
	r, err := w.client(nil).Register(w.ctx, connect.NewRequest(b.hostRequest(w.t, token)))
	if err != nil {
		return nil, err
	}
	if c := r.Msg.GetCertificate(); len(c) != 0 {
		b.cert = c
	}
	return r.Msg, nil
}

func (w *world) host(id string) store.BrowserHost {
	w.t.Helper()
	var hs []store.BrowserHost
	w.q(func(q *store.Queries) (err error) { hs, err = q.BrowserHostGet(w.ctx, string(w.wsp), id); return err })
	if len(hs) != 1 {
		w.t.Fatalf("no host %s", id)
	}
	return hs[0]
}

// enrolHost makes b an active host with a local token.
func (w *world) enrolHost(b *fakeBroker, name string) string {
	w.t.Helper()
	r, err := w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: name, Local: "den", Key: b.id}))
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		w.t.Fatalf("a local enrolment: %v, %v", r, err)
	}
	return r.GetBrowserHostId()
}

// A host on another machine waits until a person compares its code; then the same token gets its certificate, once.
func TestAHostEnrolsWithATokenToPaste(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	tok := w.hostToken(tunnelhub.HostToken{Name: "office"})
	r, err := w.registerHost(b, tok)
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING || len(r.GetCertificate()) != 0 {
		t.Fatalf("first registration: %v, %v", r, err)
	}
	parsed, _ := tunnelhub.ParseJoinToken(tok)
	if want, _ := sas.DeriveHost(b.idKey.Public().(ed25519.PublicKey), w.gid, parsed.ID); r.GetSas() != want || r.GetBrokerId() != string(b.id) {
		t.Errorf("code %q, key %q; want %q, %q", r.GetSas(), r.GetBrokerId(), want, b.id)
	}
	id := r.GetBrowserHostId()
	h := w.host(id)
	if h.Status != tunnelhub.HostPending || h.Name != "office" || h.Scope != "shared" || h.RegisteredFrom != "127.0.0.1" {
		t.Errorf("record: %s %s %s from %q", h.Status, h.Name, h.Scope, h.RegisteredFrom)
	}
	// Somebody else with the token gets nothing, also after the approval.
	if _, err := w.registerHost(newBroker(t), tok); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("another key with the bound token: %v", err)
	}
	if r, err := w.registerHost(b, tok); err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING {
		t.Fatalf("asking again: %v, %v", r, err)
	}
	if _, err := w.hub.ApproveHost(w.ctx, w.wsp, id, w.host(id).Sas, w.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := w.hub.ApproveHost(w.ctx, w.wsp, id, w.host(id).Sas, w.owner); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("approving twice: %v", err)
	}
	if r, err := w.registerHost(b, tok); err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE || len(b.cert) == 0 {
		t.Fatalf("after the approval: %v, %v", r, err)
	}
	if got, err := w.in(b.tlsCert()); err != nil || got != id {
		t.Errorf("the Link lets in %q, %v", got, err)
	}
	if _, err := w.registerHost(b, tok); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the used token again: %v", err)
	}
}

// A host that waits for its code may come with a new token: the record takes the token's name and its code, and the token
// before is used up. A paused host never takes another token (an active one does: TestAnActiveHostWithANewToken).
func TestAWaitingHostComesWithANewToken(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	first := w.hostToken(tunnelhub.HostToken{Name: "office"})
	r, err := w.registerHost(b, first)
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING {
		t.Fatalf("first registration: %v, %v", r, err)
	}
	id, code := r.GetBrowserHostId(), r.GetSas()
	w.enrolHost(newBroker(t), "den")
	if _, err := w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "den"})); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Errorf("a new token with another host's name: %v", err)
	}
	r, err = w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "attic"}))
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING || r.GetBrowserHostId() != id || r.GetSas() == code {
		t.Fatalf("with a new token: %v, %v; code before %q", r, err, code)
	}
	if h := w.host(id); h.Name != "attic" || h.Sas != r.GetSas() {
		t.Errorf("record: %s, code %q", h.Name, h.Sas)
	}
	if _, err := w.registerHost(b, first); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the token before: %v", err)
	}
	parsed, _ := tunnelhub.ParseJoinToken(first)
	w.q(func(q *store.Queries) error { // the list of tokens doesn't show it as one that waits
		toks, err := q.JoinTokensInUse(w.ctx, string(w.wsp), time.Now())
		for _, t := range toks {
			if t.ID == parsed.ID {
				return errors.New("the token before can still be used")
			}
		}
		return err
	})
	r, err = w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "attic", Local: "attic", Key: b.id}))
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE || r.GetBrowserHostId() != id {
		t.Fatalf("with a local token: %v, %v", r, err)
	}
	if got, err := w.in(b.tlsCert()); err != nil || got != id {
		t.Errorf("the Link lets in %q, %v", got, err)
	}
	if _, err := w.hub.PauseHost(w.ctx, w.wsp, id, true, w.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "attic"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a paused host with a new token: %v", err)
	}
}

// A local token makes its host active at the first registration, and works once.
func TestALocalTokenWorksOnce(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	tok := w.hostToken(tunnelhub.HostToken{Name: "desk", Local: "the desk", Key: b.id})
	// Whoever else comes first with it gets nothing, and takes nothing from the host it was made for.
	if _, err := w.registerHost(newBroker(t), tok); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("another key with a local token: %v", err)
	}
	r, err := w.registerHost(b, tok)
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE || len(r.GetCertificate()) == 0 || len(r.GetTrustBundle()) == 0 {
		t.Fatalf("%v, %v", r, err)
	}
	if h := w.host(r.GetBrowserHostId()); h.ApprovedBy == nil || *h.ApprovedBy != string(w.owner) {
		t.Errorf("approved by %v", h.ApprovedBy)
	}
	// Used up in the record, not only where its workspace is looked up.
	parsed, _ := tunnelhub.ParseJoinToken(tok)
	w.q(func(q *store.Queries) error {
		toks, err := q.JoinTokensInUse(w.ctx, string(w.wsp), time.Now())
		for _, t := range toks {
			if t.ID == parsed.ID {
				return errors.New("the local token can still be used")
			}
		}
		return err
	})
	for _, again := range []*fakeBroker{b, newBroker(t)} {
		if _, err := w.registerHost(again, tok); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("the token a second time: %v", err)
		}
	}
	// Another machine can't take the name.
	if _, err := w.registerHost(newBroker(t), w.hostToken(tunnelhub.HostToken{Name: "desk"})); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Errorf("a second host with the name: %v", err)
	}
	for _, bad := range []tunnelhub.HostToken{{Name: ""}, {Name: "Desk"}, {Name: "a b"}, {Name: "d", Local: strings.Repeat("m", 256), Key: b.id},
		{Name: "d", Local: "desk"}, {Name: "d", Key: b.id}, {Name: "d", Local: "desk", Key: "brh_x"}} {
		if _, err := w.hub.NewHostToken(w.ctx, w.wsp, w.owner, bad, time.Minute); kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

// A key is a broker's or a host's, and opens only its own door; a token is for one of the two.
func TestAKeyIsABrokersOrAHosts(t *testing.T) {
	w := newHostWorld(t)
	broker, host := newBroker(t), newBroker(t)
	w.join(broker)
	w.enrolHost(host, "den")

	if _, err := w.registerHost(broker, w.hostToken(tunnelhub.HostToken{Name: "other"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a broker's key as a host: %v", err)
	}
	jt, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.client(nil).Register(w.ctx, connect.NewRequest(host.registerRequest(t, jt.Token))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a host's key as a broker: %v", err)
	}
	if _, err := w.registerHost(newBroker(t), jt.Token); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a broker's token for a host: %v", err)
	}
	if _, err := w.client(nil).Register(w.ctx, connect.NewRequest(newBroker(t).registerRequest(t, w.hostToken(tunnelhub.HostToken{Name: "x"})))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a host's token for a broker: %v", err)
	}
	withSealing := newBroker(t).registerRequest(t, w.hostToken(tunnelhub.HostToken{Name: "y"}))
	withSealing.BrowserHost = true
	if _, err := w.client(nil).Register(w.ctx, connect.NewRequest(withSealing)); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a host with a sealing key: %v", err)
	}
	other := newBroker(t)
	stranger := other.hostRequest(t, w.hostToken(tunnelhub.HostToken{Name: "z"}))
	stranger.Csr = newBroker(t).csr(t) // somebody else's CSR
	if _, err := w.client(nil).Register(w.ctx, connect.NewRequest(stranger)); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a host without its key's CSR: %v", err)
	}

	if _, err := w.in(broker.tlsCert()); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a broker's certificate on the Link: %v", err)
	}
	if _, err := w.renewHost(broker.tlsCert(), broker.csr(t)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a broker renews on the Link: %v", err)
	}
	if err := ends(t, w.hello(host), 10*time.Second); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a host's certificate on the Tunnel: %v", err)
	}
	if _, err := w.renew(host.tlsCert(), host.csr(t)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a host renews on the Tunnel: %v", err)
	}
	if _, err := w.in(nil); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("no certificate on the Link: %v", err)
	}
}

// Paused, a host is let in no more and still renews; withdrawn, nothing of it works. Its record stays.
func TestPausingAndWithdrawingAHost(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	id := w.enrolHost(b, "den")
	if _, err := w.hub.PauseHost(w.ctx, w.wsp, id, true, w.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := w.in(b.tlsCert()); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("paused, it is let in: %v", err)
	}
	if _, err := w.renewHost(b.tlsCert(), b.csr(t)); err != nil {
		t.Errorf("paused, it can't renew: %v", err)
	}
	if _, err := w.hub.PauseHost(w.ctx, w.wsp, id, false, w.owner); err != nil {
		t.Fatal(err)
	}
	if got, err := w.in(b.tlsCert()); err != nil || got != id {
		t.Errorf("resumed: %q, %v", got, err)
	}
	if _, err := w.hub.WithdrawHost(w.ctx, w.wsp, id, w.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := w.in(b.tlsCert()); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), tunnelhub.HostWithdrawnMessage) {
		t.Errorf("withdrawn, on the Link: %v", err)
	}
	if _, err := w.renewHost(b.tlsCert(), b.csr(t)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("withdrawn, it renews: %v", err)
	}
	for _, again := range []func() error{
		func() error { _, err := w.hub.WithdrawHost(w.ctx, w.wsp, id, w.owner); return err },
		func() error { _, err := w.hub.PauseHost(w.ctx, w.wsp, id, false, w.owner); return err },
		func() error { _, err := w.hub.ApproveHost(w.ctx, w.wsp, id, w.host(id).Sas, w.owner); return err },
	} {
		if err := again(); kelso.CodeOf(err) != problem.Conflict {
			t.Errorf("a change of a withdrawn host: %v", err)
		}
	}
	if h := w.host(id); h.Status != tunnelhub.HostRemoved || h.WithdrawnBy == nil {
		t.Errorf("record: %s by %v", h.Status, h.WithdrawnBy)
	}
	if _, err := w.hub.WithdrawHost(w.ctx, w.wsp, "brh_none", w.owner); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("no such host: %v", err)
	}
}

// A host that doesn't come back is refused for good, also with a new token for its key, and nothing changes it any more. Its
// name is free again, and only then.
func TestAHostThatDoesntComeBack(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	id := w.enrolHost(b, "den")
	if _, err := w.hub.WithdrawHost(w.ctx, w.wsp, id, w.owner); err != nil {
		t.Fatal(err)
	}
	other := newBroker(t)
	if _, err := w.registerHost(other, w.hostToken(tunnelhub.HostToken{Name: "den"})); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Errorf("the name of a withdrawn host: %v", err)
	}
	changed := kelso.New(problem.Conflict, "what the step-up showed has changed")
	if _, err := w.hub.GiveUpHost(w.ctx, w.wsp, id, w.owner, func(*store.Queries) error { return changed }); !errors.Is(err, changed) {
		t.Errorf("a give-up whose statement has changed: %v", err)
	}
	if h := w.host(id); h.Status == tunnelhub.HostGone {
		t.Error("given up after a refusal")
	}
	if _, err := w.hub.GiveUpHost(w.ctx, w.wsp, id, w.owner, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.in(b.tlsCert()); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), tunnelhub.HostGoneMessage) {
		t.Errorf("gone, on the Link: %v", err)
	}
	if _, err := w.renewHost(b.tlsCert(), b.csr(t)); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), tunnelhub.HostGoneMessage) {
		t.Errorf("gone, it renews: %v", err)
	}
	if _, err := w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "den2", Local: "den", Key: b.id})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("gone, its key enrols again: %v", err)
	}
	for _, again := range []func() error{
		func() error { _, err := w.hub.GiveUpHost(w.ctx, w.wsp, id, w.owner, nil); return err },
		func() error { _, err := w.hub.WithdrawHost(w.ctx, w.wsp, id, w.owner); return err },
		func() error { _, err := w.hub.PauseHost(w.ctx, w.wsp, id, false, w.owner); return err },
		func() error { _, err := w.hub.ApproveHost(w.ctx, w.wsp, id, w.host(id).Sas, w.owner); return err },
	} {
		if err := again(); kelso.CodeOf(err) != problem.Conflict {
			t.Errorf("a change of a host that is gone: %v", err)
		}
	}
	if h := w.host(id); h.Status != tunnelhub.HostGone || h.WithdrawnBy == nil {
		t.Errorf("record: %s by %v", h.Status, h.WithdrawnBy)
	}
	r, err := w.registerHost(other, w.hostToken(tunnelhub.HostToken{Name: "den", Local: "den", Key: other.id}))
	if err != nil || r.GetBrowserHostId() == id {
		t.Errorf("the name of a host that is gone: %v, %v", r, err)
	}
	if _, err := w.registerHost(newBroker(t), w.hostToken(tunnelhub.HostToken{Name: "den"})); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Errorf("the name of the new host: %v", err)
	}
}

// A host's certificate opens the Link of its own workspace only.
func TestAHostOfAnotherWorkspace(t *testing.T) {
	w := newHostWorld(t)
	o := w.second()
	b := newBroker(t)
	o.enrolHost(b, "den")
	if _, err := w.in(b.tlsCert()); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("another workspace's host: %v", err)
	}
}

// A machine that was off for long gets a new certificate with its expired one, as a broker does.
func TestAHostComesBackAfterItsCertificateExpired(t *testing.T) {
	clock := fakes.NewClock(time.Now())
	w := newHostWorld(t, func(c *tunnelhub.Config) { c.Clock = clock })
	b := newBroker(t)
	id := w.enrolHost(b, "den")
	clock.Advance(40 * 24 * time.Hour)
	if _, err := w.in(b.tlsCert()); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("the expired certificate on the Link: %v", err)
	}
	der, err := w.renewHost(b.tlsCert(), b.csr(t))
	if err != nil {
		t.Fatal(err)
	}
	b.cert = der
	if got, err := w.in(b.tlsCert()); err != nil || got != id {
		t.Errorf("after the renewal: %q, %v", got, err)
	}
	if h := w.host(id); h.CertNotAfter == nil || !h.CertNotAfter.After(clock.Now()) {
		t.Errorf("the record's certificate ends %v", h.CertNotAfter)
	}
	// A CSR for another key gets nothing.
	if _, err := w.renewHost(b.tlsCert(), newBroker(t).csr(t)); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("another key's CSR: %v", err)
	}
}

// A personal host holds only its owner's personal profiles.
func TestAPersonalHostHoldsItsOwnersProfilesOnly(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	r, err := w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "mine", Owner: core.UserID(w.owner), Local: "laptop", Key: b.id}))
	if err != nil {
		t.Fatal(err)
	}
	host := r.GetBrowserHostId()
	if h := w.host(host); h.Scope != "personal" || h.OwnerUserID == nil || *h.OwnerUserID != string(w.owner) {
		t.Fatalf("record: %s, %v", h.Scope, h.OwnerUserID)
	}
	other := w.member("other")
	for name, c := range map[string]struct {
		scope string
		owner *string
		ok    bool
	}{
		"its owner's":     {"personal", ptr(string(w.owner)), true},
		"shared":          {"shared", nil, false},
		"somebody else's": {"personal", ptr(other), false},
	} {
		t.Run(name, func(t *testing.T) {
			err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
				_, err := q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: ids.New(ids.PrefixConnection),
					Label: "shop " + name, Connector: core.ConnectorBrowser, ConnectorMajor: 1, Scope: c.scope, OwnerUserID: c.owner,
					BrowserHostID: &host, Config: []byte(`{}`), Status: "active", Health: "unknown", Origin: "tunnel", Now: time.Now()})
				return err
			})
			if (err == nil) != c.ok {
				t.Errorf("taken: %v", err)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// member adds a person to the workspace and returns their id.
func (w *world) member(handle string) string {
	w.t.Helper()
	id := ids.New(ids.PrefixUser)
	w.q(func(q *store.Queries) error {
		_, err := q.CreateUser(w.ctx, store.CreateUserParams{WorkspaceID: string(w.wsp), ID: id, Handle: handle, DisplayName: handle})
		return err
	})
	return id
}
