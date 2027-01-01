package pool

import (
	"context"
	"errors"
	"net"
	"strconv"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

var ErrDestinationNotAdmitted = errors.New("pool: destination_not_admitted")

// SetSignInServers changes only admission in the host list whose last change is at. A concurrent product or app
// change refuses it, so the caller can read the new number and retry without replacing those fields.
func (r *Register) SetSignInServers(rules []brokerlocal.SignInServers, at uint64) (bool, error) {
	l, err := r.HostList()
	if err != nil {
		return false, err
	}
	l.SignInServers = rules
	return r.SetHostList(l, at)
}

// SignInServer checks the current host policy on preparation and every new connection. Origin is an exact
// protocol/host/port; a redirect or another server cannot borrow its private-address permission.
type SignInServer struct {
	Register *Register
	Service  string
	Origin   string
	Dialer   *netguard.Dialer
}

func (s SignInServer) guard() (*netguard.Dialer, string, string, error) {
	_, host, port, err := brokerlocal.SignInOrigin(s.Service, s.Origin)
	if err != nil || s.Register == nil {
		return nil, "", "", ErrDestinationNotAdmitted
	}
	l, err := s.Register.HostList()
	if err != nil {
		return nil, "", "", err
	}
	allowed, private := l.AdmitsSignIn(s.Service, s.Origin)
	if !allowed {
		return nil, "", "", ErrDestinationNotAdmitted
	}
	var d netguard.Dialer
	if s.Dialer != nil {
		d = *s.Dialer
	}
	// Public admission must not inherit private exceptions from an ordinary connection's dialer.
	d.AllowPrivate = nil
	if private {
		d.AllowPrivate = []string{host}
	}
	return &d, host, net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// Check verifies every DNS answer before asking for a secret. DialContext resolves and checks again before dialing.
func (s SignInServer) Check(ctx context.Context) error {
	d, host, _, err := s.guard()
	if err != nil {
		return err
	}
	_, lookupErr := d.Check(ctx, host)
	if err := s.recheck(len(d.AllowPrivate) != 0); err != nil {
		return err
	}
	return lookupErr
}

func (s SignInServer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d, _, want, err := s.guard()
	if err != nil {
		return nil, err
	}
	if address != want {
		return nil, ErrDestinationNotAdmitted
	}
	conn, dialErr := d.DialContext(ctx, network, address)
	if err := s.recheck(len(d.AllowPrivate) != 0); err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	if dialErr != nil {
		return conn, dialErr
	}
	return &signInConn{Conn: conn, server: s, private: len(d.AllowPrivate) != 0}, nil
}

// A reusable connection keeps the permission it opened under; resolving the name again cannot renew it.
type signInConn struct {
	net.Conn
	server  SignInServer
	private bool
}

func (c *signInConn) CheckAdmission() error { return c.server.recheck(c.private) }

// Resolution and dialing do not hold the host-list lock. Their result is usable only under the same permission
// they began with; in particular a listed private exception cannot survive a change to public-only admission.
func (s SignInServer) recheck(wasPrivate bool) error {
	l, err := s.Register.HostList()
	if err != nil {
		return err
	}
	allowed, private := l.AdmitsSignIn(s.Service, s.Origin)
	if !allowed || private != wasPrivate {
		return ErrDestinationNotAdmitted
	}
	return nil
}
