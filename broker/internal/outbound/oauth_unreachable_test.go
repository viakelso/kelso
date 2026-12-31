package outbound_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/netguard"
)

// brokenNet fails the lookups or the dials of the broker while it is set.
type brokenNet struct {
	host         string // whose lookup fails; "" for all
	lookup, dial error
	conn         net.Conn // what a dial gives instead of the fake's connection
	next         netguard.Resolver
	open         []net.Conn // the connections it let through
}

// drop closes the connections the broker keeps, as a network that goes away does.
func (b *brokenNet) drop() {
	for _, c := range b.open {
		_ = c.Close()
	}
	b.open = nil
}

func (b *brokenNet) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if b.lookup != nil && (b.host == "" || b.host == host) {
		return nil, b.lookup
	}
	return b.next.LookupNetIP(ctx, network, host)
}

func (b *brokenNet) option(c *outbound.Config) {
	b.next = c.Dialer.Resolver
	c.Dialer.Resolver = b
	dial := c.Dialer.Dial
	c.Dialer.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if b.dial != nil || b.conn != nil {
			return b.conn, b.dial
		}
		conn, err := dial(ctx, network, addr)
		if err == nil {
			b.open = append(b.open, conn)
		}
		return conn, err
	}
}

// A sign-in whose token endpoint the broker can't reach names that server and how it failed, not a refusal of the
// service, and never an address the broker's network gave. What fails once a connection stands stays upstream_error.
func TestOAuthUnreachableTokenEndpoint(t *testing.T) {
	const inner = "10.11.12.13"
	dialErr := func(err error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP(inner), Port: 443}, Err: err}
	}
	gone, other := net.Pipe()
	_ = other.Close()
	for _, tc := range []struct {
		name  string
		net   brokenNet
		cause string // "" for upstream_error
	}{
		{"no such host", brokenNet{lookup: &net.DNSError{Err: "no such host", Name: fakes.HostOAuth, Server: inner + ":53", IsNotFound: true}}, "the host name doesn't resolve"},
		{"name server silent", brokenNet{lookup: &net.DNSError{Err: "i/o timeout", Name: fakes.HostOAuth, Server: inner + ":53", IsTimeout: true}}, "the host name could not be looked up"},
		{"refused", brokenNet{dial: dialErr(syscall.ECONNREFUSED)}, "connection refused"},
		{"no route", brokenNet{dial: dialErr(syscall.EHOSTUNREACH)}, "no route to the host"},
		{"silent", brokenNet{dial: dialErr(context.DeadlineExceeded)}, "connect timeout"},
		{"closed after the connect", brokenNet{conn: gone}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var broken brokenNet
			w := newWorld(t, broken.option)
			con := w.connection("github", false)
			w.app(con, fakes.GitHubClient)
			b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
			if err != nil {
				t.Fatal(err)
			}
			code, st := w.consent(b.AuthorizeURL)
			broken.lookup, broken.dial, broken.conn = tc.net.lookup, tc.net.dial, tc.net.conn
			_, err = w.oauth.Complete(w.ctx, con, "", st, code, "")
			var ge *grant.Error
			if !errors.As(err, &ge) {
				t.Fatalf("%v", err)
			}
			if tc.cause == "" {
				if ge.Code != grant.RefusalUpstreamError {
					t.Fatalf("%s %q", ge.Code, ge.Reason)
				}
				return
			}
			if want := "https://" + fakes.HostOAuth + ": " + tc.cause + state.UnreachableHint; ge.Code != grant.RefusalEndpointUnreachable || ge.Reason != want {
				t.Fatalf("%s %q, want %q", ge.Code, ge.Reason, want)
			}
			if grant.RefusalDetail(ge.Code, ge.Reason) == "" {
				t.Error("the reason can't be a refusal_detail")
			}
			if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); err == nil {
				t.Error("a credential was stored")
			}
		})
	}
}

// A renewal that can't reach the token endpoint isn't refused by the service: the call fails as before, the refresh token
// stays, and the next call renews.
func TestRefreshUnreachable(t *testing.T) {
	var broken brokenNet
	w := newWorld(t, broken.option)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.env.OAuth.AccessTTL = 30 * time.Second // renewed before the next call
	w.connectOAuth(con)
	w.env.OAuth.AccessTTL = time.Hour
	before, _ := stored(t, w, con)
	broken.drop()
	broken.host, broken.lookup = fakes.HostOAuth, &net.DNSError{Err: "no such host", IsNotFound: true}
	expect(t, w.get(con), brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError)
	if after, _ := stored(t, w, con); after.Version != before.Version {
		t.Fatal("stored credential changed")
	}
	broken.lookup = nil
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
}

// An MCP server that can't be reached is named when the sign-in begins, and nobody is sent anywhere.
func TestMCPServerSignInUnreachable(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	var broken brokenNet
	w := newWorldManifests(t, ms, broken.option)
	con := w.mcpConnection("notion", nil)
	broken.lookup = &net.DNSError{Err: "no such host", IsNotFound: true}
	_, err = w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal)
	if refusal(err) != grant.RefusalEndpointUnreachable || !strings.Contains(err.Error(), "https://"+fakes.HostNotionMCP+": the host name doesn't resolve") {
		t.Fatalf("%v", err)
	}
}
