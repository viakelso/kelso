package store

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrUnverifiedTLS is returned for a connection string that would reach a Postgres on another host without verifying
// its certificate and name. sslmode=require and prefer (the driver's default) don't verify either, and prefer falls
// back to plaintext: whoever is on the path could then read and change everything the gateway stores.
var ErrUnverifiedTLS = errors.New("store: the connection to a database on another host is not verified: add sslmode=verify-full " +
	"to its URL (and sslrootcert=<file> for a private CA), or set KELSO_DATABASE_ALLOW_UNVERIFIED_TLS=true where nobody else " +
	"can reach the network between them")

// parseDSN parses dsn and refuses one that reaches another host unverified, unless opts allows it. No error repeats
// the DSN.
func parseDSN(dsn string, opts Options) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, ErrBadDSN
	}
	if opts.AllowUnverifiedTLS {
		return cfg, nil
	}
	c := cfg.ConnConfig
	// verify-full alone leaves InsecureSkipVerify unset: verify-ca sets it and checks the chain without the name.
	if !local(c.Host) && (c.TLSConfig == nil || c.TLSConfig.InsecureSkipVerify) {
		return nil, ErrUnverifiedTLS
	}
	for _, f := range c.Fallbacks { // further hosts, and the weaker attempts of allow and prefer
		if !local(f.Host) && (f.TLSConfig == nil || f.TLSConfig.InsecureSkipVerify) {
			return nil, ErrUnverifiedTLS
		}
	}
	return cfg, nil
}

// local reports a host whose connection doesn't leave this machine: a Unix socket's directory, or loopback.
func local(host string) bool {
	if network, _ := pgconn.NetworkAddress(host, 0); network == "unix" || strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}
