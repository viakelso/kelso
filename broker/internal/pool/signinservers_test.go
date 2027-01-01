package pool

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

func TestAdmissionOnlyHostListSurvivesRestartAndKeepsOtherSettings(t *testing.T) {
	r, dir := newRegister(t)
	rules := []brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInPublic}}
	if changed, err := r.SetSignInServers(rules, 0); err != nil || !changed {
		t.Fatalf("first admission policy lost without products: %v, %v", changed, err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := open(t, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	l, err := r.HostList()
	if err != nil || len(l.SignInServers) != 1 {
		t.Fatalf("admission disappeared on restart: %+v, %v", l, err)
	}
	l.Products = []brokerlocal.Product{{ID: "planner", ManagingApp: app1}}
	l.OwnApps = []brokerlocal.OwnAppUse{{Service: "slack", Use: brokerlocal.UseHistory, RestsOn: "operator's policy"}}
	if _, err := r.SetHostList(l, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SetSignInServers(nil, 1); !errors.Is(err, ErrListChanged) {
		t.Fatalf("stale admission overwrote product update: %v", err)
	}
	if _, err := r.SetSignInServers(nil, 2); err != nil {
		t.Fatal(err)
	}
	l, err = r.HostList()
	if err != nil || len(l.SignInServers) != 0 || len(l.Products) != 1 || len(l.OwnApps) != 1 {
		t.Fatalf("admission update changed product/app settings: %+v, %v", l, err)
	}
	changes, err := r.HostListChanges()
	if err != nil || len(changes) != 3 {
		t.Fatalf("changes not numbered: %d, %v", len(changes), err)
	}
}

func TestAdmissionChecksAllAddressesAndRechecksOnDial(t *testing.T) {
	r, _ := newRegister(t)
	ctx := context.Background()
	public := netip.MustParseAddr("8.8.8.8")
	private := netip.MustParseAddr("10.0.0.2")
	metadata := netip.MustParseAddr("169.254.169.254")
	resolver := netguard.StaticResolver{"mail.example": {public}}
	dialed := 0
	stop := errors.New("test dial")
	base := &netguard.Dialer{Resolver: resolver, AllowPrivate: []string{"mail.example"}, Dial: func(context.Context, string, string) (net.Conn, error) { dialed++; return nil, stop }}
	s := SignInServer{Register: r, Service: "mail", Origin: "imap://mail.example:993", Dialer: base}
	apply := func(mode string, origins ...string) {
		t.Helper()
		n, err := r.HostListNumber()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.SetSignInServers([]brokerlocal.SignInServers{{Service: "mail", Mode: mode, Servers: origins}}, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Check(ctx); !errors.Is(err, ErrDestinationNotAdmitted) {
		t.Fatalf("unconfigured service opened: %v", err)
	}
	apply(brokerlocal.SignInPublic)
	if err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
	resolver["mail.example"] = []netip.Addr{public, private}
	if _, err := s.DialContext(ctx, "tcp", "mail.example:993"); !errors.Is(err, netguard.ErrBlocked) || dialed != 0 {
		t.Fatalf("public inherited a private exception or ignored a DNS answer: %v, %d", err, dialed)
	}
	apply(brokerlocal.SignInPublic, s.Origin)
	resolver["mail.example"] = []netip.Addr{private}
	if err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DialContext(ctx, "tcp", "mail.example:993"); !errors.Is(err, stop) || dialed != 1 {
		t.Fatalf("listed private origin refused: %v, %d", err, dialed)
	}
	if len(base.AllowPrivate) != 1 {
		t.Fatal("base dialer mutated")
	}
	if _, err := s.DialContext(ctx, "tcp", "mail.example:465"); !errors.Is(err, ErrDestinationNotAdmitted) || dialed != 1 {
		t.Fatalf("other port borrowed permission: %v, %d", err, dialed)
	}
	other := s
	other.Origin = "submission://mail.example:993"
	if err := other.Check(ctx); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("other protocol borrowed private permission: %v", err)
	}
	resolver["mail.example"] = []netip.Addr{public, metadata}
	if err := s.Check(ctx); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("listed metadata was allowed: %v", err)
	}
	resolver["mail.example"] = []netip.Addr{private}
	base.ExtraForbidden = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if err := s.Check(ctx); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("extra forbidden ranges lost: %v", err)
	}
	base.ExtraForbidden = nil
	apply(brokerlocal.SignInList, "imap://other.example:993")
	if _, err := s.DialContext(ctx, "tcp", "mail.example:993"); !errors.Is(err, ErrDestinationNotAdmitted) || dialed != 1 {
		t.Fatalf("withdrawn origin still dialed: %v, %d", err, dialed)
	}
}

func TestAdmissionRefusalDoesNotEchoCredentialsInAnOrigin(t *testing.T) {
	r, _ := newRegister(t)
	origin := "imap://user:" + canary.New("server-admission") + "@mail.example:993"
	_, err := r.SetSignInServers([]brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInList, Servers: []string{origin}}}, 0)
	if err == nil {
		t.Fatal("credential in origin accepted")
	}
	canary.AssertAbsent(t, "refusal", []byte(err.Error()))
}
