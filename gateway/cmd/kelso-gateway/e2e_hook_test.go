//go:build kelso_e2e

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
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

// Test scheduling may retry a pending deletion sooner; it never replaces the operation or its error, timeout or limits.
func TestE2EDeletionDeletionInterval(t *testing.T) {
	for _, value := range []string{"", "1s", "1m", "0s", "500ms", "61s", "bad"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv(e2eDeletionEnv, value)
			called := 0
			run := func(context.Context, core.WorkspaceID) (time.Duration, error) { called++; return -1, nil }
			all := []jobs.Job{{Name: deletionJob, Run: run, Delay: time.Minute, FindEvery: 15 * time.Second, Timeout: 5 * time.Minute, MaxPause: 2 * time.Minute, Limit: 1}, {Name: "other", Run: run, Delay: time.Hour, FindEvery: time.Minute}}
			err := e2eJobOptions(all, slog.New(slog.DiscardHandler))
			valid := value == "" || value == "1s" || value == "1m"
			if (err == nil) != valid {
				t.Fatalf("%q: %v", value, err)
			}
			if err != nil {
				return
			}
			interval := time.Minute
			if value == "1s" {
				interval = time.Second
			}
			if all[0].Delay != interval || all[0].FindEvery != min(15*time.Second, interval) || all[0].Timeout != 5*time.Minute || all[0].MaxPause != 2*time.Minute || all[0].Limit != 1 {
				t.Fatalf("changed deletion safeguards: %+v", all[0])
			}
			if all[1].Delay != time.Hour || all[1].FindEvery != time.Minute {
				t.Fatal("changed another job")
			}
			next, err := all[0].Run(t.Context(), "wsp_test")
			want := interval
			if value == "" {
				want = -1
			}
			if err != nil || called != 1 || next != want {
				t.Fatalf("round: %v %v, calls %d", next, err, called)
			}
		})
	}
	t.Setenv(e2eDeletionEnv, "1s")
	failed := errors.New("failed round")
	all := []jobs.Job{{Name: deletionJob, Delay: time.Minute, Run: func(context.Context, core.WorkspaceID) (time.Duration, error) { return time.Minute, failed }}}
	if err := e2eJobOptions(all, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if next, err := all[0].Run(t.Context(), "wsp_test"); next != time.Minute || !errors.Is(err, failed) {
		t.Fatalf("changed a failed round: %v %v", next, err)
	}
}

// The hook moves the day a service's rule begins in the manifests the gateway serves by.
func TestE2EProviderRules(t *testing.T) {
	for from, forbids := range map[string]bool{"2020-01-01T00:00:00Z": true, "2200-01-01T00:00:00Z": false} {
		t.Setenv(e2eProviderRulesEnv, from)
		_, _, srcs, err := registry()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range srcs {
			if s.Manifest.ID == "google" && (s.Manifest.Forbids(grant.UseAgent, manifest.WayAPI, time.Now()) != nil) != forbids {
				t.Errorf("from %s: forbids %v", from, !forbids)
			}
		}
	}
	t.Setenv(e2eProviderRulesEnv, "tomorrow")
	if _, _, _, err := registry(); err == nil {
		t.Error("a date that is none was taken")
	}
}
