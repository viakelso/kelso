//go:build kelso_e2e

package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

func TestE2EAuditCheckpointInterval(t *testing.T) {
	for _, c := range []struct {
		env     string
		want    time.Duration // the interval set; 0: left as it was
		wantErr bool
	}{
		{env: "", want: 0},
		{env: "2s", want: 2 * time.Second},
		{env: "1s", want: time.Second},
		{env: "60s", want: time.Minute},
		{env: "500ms", wantErr: true},
		{env: "61s", wantErr: true},
		{env: "-5s", wantErr: true},
		{env: "5", wantErr: true},
	} {
		t.Run(c.env, func(t *testing.T) {
			t.Setenv(e2eCheckpointEnv, c.env)
			var out bytes.Buffer
			var cfg audit.Config
			err := e2eAuditOptions(&cfg, slog.New(slog.NewTextHandler(&out, nil)))
			if (err != nil) != c.wantErr {
				t.Fatalf("err %v, want error: %v", err, c.wantErr)
			}
			if cfg.CheckpointInterval != c.want {
				t.Errorf("interval %v, want %v", cfg.CheckpointInterval, c.want)
			}
			// The warning says what the build is whenever the hook changes something, and only then.
			if warned := strings.Contains(out.String(), "end-to-end test build"); warned != (c.want != 0) {
				t.Errorf("warned %v for %q:\n%s", warned, c.env, out.String())
			}
		})
	}
}

// The hook only shortens the life of a broker's certificate.
func TestE2EBrokerCertLife(t *testing.T) {
	for _, c := range []struct {
		env     string
		want    time.Duration
		wantErr bool
	}{{"", 0, false}, {"5s", 5 * time.Second, false}, {"25h", 0, true}, {"0s", 0, true}, {"5", 0, true}} {
		t.Setenv(e2eCertLifeEnv, c.env)
		var cfg tunnelhub.Config
		if err := e2eHubOptions(&cfg, slog.New(slog.DiscardHandler)); (err != nil) != c.wantErr || cfg.CertLife != c.want {
			t.Errorf("%q: %v, %v; want %v, error %v", c.env, cfg.CertLife, err, c.want, c.wantErr)
		}
	}
}
