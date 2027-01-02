package main

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

type countingResolver struct {
	netguard.StaticResolver
	asked []string
}

func (r *countingResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.asked = append(r.asked, host)
	return r.StaticResolver.LookupNetIP(ctx, network, host)
}

// Whoever can type servers learns nothing of the names in the pool host's own network, and where only some servers are admitted,
// another name isn't even looked up.
func TestTypedServersDontTellPrivateNames(t *testing.T) {
	reg, err := pool.OpenRegister(filepath.Join(t.TempDir(), "register"), "pool_test", true)
	if err != nil {
		t.Fatal(err)
	}
	admit := func(mode string, servers ...string) {
		t.Helper()
		at, err := reg.HostListNumber()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = reg.SetSignInServers([]brokerlocal.SignInServers{{Service: "gitlab", Mode: mode, Servers: servers}}, at); err != nil {
			t.Fatal(err)
		}
	}
	names := &countingResolver{StaticResolver: netguard.StaticResolver{"git.example.com": {netip.MustParseAddr("93.184.216.34")}, "wiki.corp.example": {netip.MustParseAddr("10.1.2.3")},
		"both.corp.example": {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.1.2.3")}, "metadata.corp.example": {netip.MustParseAddr("169.254.169.254")}}}
	check := func(host string) (string, string) {
		s := poolInputServer{pool.SignInServer{Register: reg, Service: "gitlab", Origin: "https://" + host + ":443", Dialer: &netguard.Dialer{Resolver: names}}}
		_, err := s.DialContext(t.Context(), "tcp", host+":443")
		return state.Code(s.Check(t.Context())), state.Code(err)
	}
	admit(brokerlocal.SignInPublic)
	public := poolInputServer{pool.SignInServer{Register: reg, Service: "gitlab", Origin: "https://git.example.com:443", Dialer: &netguard.Dialer{Resolver: names}}}
	if got := state.Code(public.Check(t.Context())); got != "" { // not dialled: its address is a real one
		t.Errorf("a public server: %s", got)
	}
	for _, host := range []string{"nothere.corp.example", "wiki.corp.example", "both.corp.example", "metadata.corp.example"} {
		if prepared, dialed := check(host); prepared != brokerlocal.CodeEndpointUnreachable || dialed != prepared {
			t.Errorf("%s: %q, and %q when dialed", host, prepared, dialed)
		}
	}
	admit(brokerlocal.SignInList, "https://git.example.com:443")
	names.asked = nil
	for _, host := range []string{"nothere.corp.example", "wiki.corp.example"} {
		if prepared, dialed := check(host); prepared != "destination_not_admitted" || dialed != prepared {
			t.Errorf("%s, not on the list: %q, and %q when dialed", host, prepared, dialed)
		}
	}
	if len(names.asked) != 0 {
		t.Errorf("looked up %q", names.asked)
	}
}
