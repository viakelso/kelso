package outbound_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	mailtransport "viakelso.com/kelso/broker/internal/mail"
	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

func TestMailCachedSessionCannotKeepWithdrawnPrivatePermission(t *testing.T) {
	w := stagedMailWorld(t, false, nil)
	a := w.action(t, "cse_mail_cached_admission", true)
	begin := stagedResult(t, w.stagingCall(a), "begun")
	submit := sealInput(t, w.hostWorld, w.key, a, begin, w.srv.Password)
	stagedResult(t, w.stagingCall(submit), "staged")
	stagedResult(t, w.stagingCall(inputNext(submit, "staging.activate")), "activated")
	must(t, w.list(t, a.Staging.Connection))
	w.admission(t, []brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInPublic}})
	w.dialer.Resolver = netguard.StaticResolver{"mail.example.test": {netip.MustParseAddr("8.8.8.8")}}
	var dialed atomic.Bool
	w.dialer.Dial = func(context.Context, string, string) (net.Conn, error) {
		dialed.Store(true)
		return nil, errors.New("no external connection in this test")
	}
	if err := w.list(t, a.Staging.Connection); err == nil {
		t.Fatal("a cached private session retained withdrawn permission")
	}
	if dialed.Load() {
		t.Fatal("the refusal opened another connection")
	}
}

type changingMailAdmission struct {
	pool.SignInServer
	dialed *atomic.Bool
	change func() error
}

func (s changingMailAdmission) Check(ctx context.Context) error {
	if s.dialed.CompareAndSwap(true, false) {
		if err := s.change(); err != nil {
			return err
		}
	}
	return s.SignInServer.Check(ctx)
}
func (s changingMailAdmission) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := s.SignInServer.DialContext(ctx, network, address)
	if err == nil {
		s.dialed.Store(true)
	}
	return conn, err
}

func TestMailWithdrawalBeforeAuthenticationSpendsNoTry(t *testing.T) {
	w := stagedMailWorld(t, false, nil)
	var dialed atomic.Bool
	w.guard = func(s pool.SignInServer) mailtransport.ServerAdmission {
		return changingMailAdmission{SignInServer: s, dialed: &dialed, change: func() error {
			n, err := w.reg.HostListNumber()
			if err != nil {
				return err
			}
			_, err = w.reg.SetSignInServers([]brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInPublic}}, n)
			w.dialer.Resolver = netguard.StaticResolver{"mail.example.test": {netip.MustParseAddr("8.8.8.8")}}
			return err
		}}
	}
	a := w.action(t, "cse_mail_auth_admission", true)
	begin := stagedResult(t, w.stagingCall(a), "begun")
	submit := sealInput(t, w.hostWorld, w.key, a, begin, w.srv.Password)
	r := stagedResult(t, w.stagingCall(submit), "retry")
	if r.Code != "destination_not_admitted" || r.GetInput().GetTriesLeft() != 5 {
		t.Fatalf("authentication crossed withdrawn admission: %s", r)
	}
}
