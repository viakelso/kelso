//go:build kelso_e2e

package main

import (
	"bytes"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
)

func TestE2ERateGroupsSetsTheBurst(t *testing.T) {
	t.Setenv(e2eRateGroupsEnv, "github/core=12, slack/lists=3")
	var stderr bytes.Buffer
	e := &env{stderr: &stderr}
	if err := e2eRateGroups(e); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "never run this binary in production") {
		t.Errorf("no warning on stderr: %q", stderr.String())
	}
	emb, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	if len(e.opts.manifests.All()) != len(emb.All()) {
		t.Fatalf("%d manifests, want the %d embedded ones", len(e.opts.manifests.All()), len(emb.All()))
	}
	gh, ok := e.opts.manifests.Get("github", 1)
	if !ok {
		t.Fatal("no github manifest")
	}
	orig, _ := emb.Get("github", 1)
	if g := gh.Manifest.RateGroups["core"]; g.Burst != 12 || g.RPS != orig.Manifest.RateGroups["core"].RPS ||
		g.PollShare != orig.Manifest.RateGroups["core"].PollShare {
		t.Errorf("github core: %+v, want burst 12 and the rest as embedded (%+v)", g, orig.Manifest.RateGroups["core"])
	}
	if g := gh.Manifest.RateGroups["search"]; g != orig.Manifest.RateGroups["search"] {
		t.Errorf("github search changed: %+v", g)
	}
	sl, _ := e.opts.manifests.Get("slack", 1)
	if g := sl.Manifest.RateGroups["lists"]; g.Burst != 3 {
		t.Errorf("slack lists burst %v, want 3", g.Burst)
	}
	if len(gh.Manifest.Ops) != len(orig.Manifest.Ops) || len(gh.Manifest.Watches) != len(orig.Manifest.Watches) {
		t.Error("the override changed more than the burst")
	}
}

func TestE2ERateGroupsOff(t *testing.T) {
	t.Setenv(e2eRateGroupsEnv, "")
	e := &env{stderr: &bytes.Buffer{}}
	if err := e2eRateGroups(e); err != nil || e.opts.manifests != nil {
		t.Fatalf("unset: want the embedded manifests and no error, got %v, %v", e.opts.manifests, err)
	}
}

func TestE2ERateGroupsRefusesWhatItCantApply(t *testing.T) {
	for _, v := range []string{"github/core", "github=12", "/core=12", "github/core=0", "github/core=x",
		"nosuch/core=12", "github/nosuch=12"} {
		t.Setenv(e2eRateGroupsEnv, v)
		e := &env{stderr: &bytes.Buffer{}}
		if err := e2eRateGroups(e); err == nil {
			t.Errorf("%q: accepted", v)
		}
	}
}
