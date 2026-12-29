package store

import (
	"errors"
	"strings"
	"testing"
)

func TestUnverifiedTLSIsRefused(t *testing.T) {
	for _, v := range []string{"PGHOST", "PGSSLMODE", "PGSSLROOTCERT", "PGSERVICE"} {
		t.Setenv(v, "")
	}
	for dsn, ok := range map[string]bool{
		"postgres://u:pw@db.example.org/kelso":                                  false, // the driver's default: prefer
		"postgres://u:pw@db.example.org/kelso?sslmode=disable":                  false,
		"postgres://u:pw@db.example.org/kelso?sslmode=allow":                    false,
		"postgres://u:pw@db.example.org/kelso?sslmode=prefer":                   false,
		"postgres://u:pw@db.example.org/kelso?sslmode=require":                  false,
		"postgres://u:pw@db.example.org/kelso?sslmode=verify-ca":                false,
		"postgres://u:pw@db.example.org/kelso?sslmode=verify-full":              true,
		"host=db.example.org user=u password=pw dbname=kelso":                   false,
		"host=db.example.org user=u password=pw sslmode=verify-full":            true,
		"postgres://u:pw@10.0.0.5/kelso":                                        false,
		"postgres://u:pw@localhost/kelso":                                       true,
		"postgres://u:pw@127.0.0.1:5433/kelso?sslmode=disable":                  true,
		"postgres://u:pw@[::1]/kelso":                                           true,
		"host=/var/run/postgresql user=u dbname=kelso":                          true,
		"postgres://u:pw@localhost,db.example.org/kelso?sslmode=disable":        false, // a further host counts too
		"postgres://u:pw@db.example.org,localhost/kelso?sslmode=prefer":         false,
		"postgres://u:pw@a.example.org,b.example.org/kelso?sslmode=verify-full": true,
		"postgres://u:pw@localhost.example.org/kelso":                           false,
	} {
		_, err := parseDSN(dsn, Options{})
		if ok != (err == nil) || (!ok && !errors.Is(err, ErrUnverifiedTLS)) {
			t.Errorf("%s: %v", dsn, err)
		}
		if err != nil && strings.Contains(err.Error(), "pw@") {
			t.Errorf("the error repeats the URL: %v", err)
		}
		if _, err := parseDSN(dsn, Options{AllowUnverifiedTLS: true}); err != nil {
			t.Errorf("%s, allowed: %v", dsn, err)
		}
	}
	if _, err := parseDSN("postgres://u:s3cret@h:notaport/x", Options{}); !errors.Is(err, ErrBadDSN) || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a malformed URL: %v", err)
	}
}
