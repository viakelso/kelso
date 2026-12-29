package manifest

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/brokerlocal"
)

func TestResolveFenceNoConfig(t *testing.T) {
	m := load(t, "github")
	if TakesConfig(m) {
		t.Fatal("github takes no config")
	}
	f, err := ResolveFence(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]brokerlocal.FenceEntry{
		"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}},
		"oauth":   {{Scheme: "https", Host: "github.com", PathPrefix: "/login/oauth/access_token"}},
	}
	for slot, entries := range want {
		if !slices.Equal(f[slot], entries) {
			t.Errorf("slot %s: %+v", slot, f[slot])
		}
	}
	if len(f) != 2 {
		t.Errorf("slots %v", f)
	}
	if got := Slots(m); !slices.Equal(got, []string{"app", "default", "oauth"}) {
		t.Errorf("Slots = %v", got)
	}
	if _, err := ResolveFence(m, map[string]string{"host": "x"}); !errors.Is(err, ErrFence) {
		t.Errorf("undeclared config accepted: %v", err)
	}
}

func TestResolveFenceConfig(t *testing.T) {
	m := load(t, "jira")
	if !TakesConfig(m) {
		t.Fatal("jira takes config")
	}
	f, err := ResolveFence(m, map[string]string{"host": "jira.acme.example", "cloud": "cloud-1"})
	if err != nil {
		t.Fatal(err)
	}
	want := []brokerlocal.FenceEntry{
		{Scheme: "https", Host: "jira.acme.example", PathPrefix: "/"},
		{Scheme: "https", Host: "api.atlassian.com", PathPrefix: "/ex/jira/cloud-1/"},
	}
	if !slices.Equal(f["default"], want) {
		t.Errorf("default fence %+v", f["default"])
	}
	rec := brokerlocal.ConnectionRecord{Config: map[string]string{"host": "jira.acme.example", "cloud": "cloud-1"}, Fence: f}
	hosts, err := ConfigHosts(m, rec)
	if err != nil || !slices.Equal(hosts, []string{"jira.acme.example"}) {
		t.Errorf("ConfigHosts = %v, %v", hosts, err)
	}
	// A host narrowed out of the record's fence is no longer private-allowed.
	rec.Fence = map[string][]brokerlocal.FenceEntry{"default": {want[1]}}
	if hosts, _ := ConfigHosts(m, rec); len(hosts) != 0 {
		t.Errorf("ConfigHosts after narrowing = %v", hosts)
	}
	if got := Slots(m); !slices.Equal(got, []string{"default"}) {
		t.Errorf("Slots = %v", got)
	}
	for _, cfg := range []map[string]string{
		{"host": "jira.acme.example"},                               // missing cloud
		{"host": "evil.example/x", "cloud": "cloud-1"},              // slash
		{"host": "user@evil.example", "cloud": "cloud-1"},           // userinfo
		{"host": "evil.example:443", "cloud": "cloud-1"},            // port
		{"host": "jira.acme.example", "cloud": "cloud-1/../admin"},  // traversal
		{"host": "jira.acme.example", "cloud": "other"},             // pattern
		{"host": "jira.acme.example", "cloud": "cloud-1", "x": "y"}, // undeclared
		{"host": "", "cloud": "cloud-1"},                            // empty
		{"host": "evil.example%2f", "cloud": "cloud-1"},             // escape
		{"host": "JIRA_ACME", "cloud": "cloud-1"},                   // not a host name
	} {
		if _, err := ResolveFence(m, cfg); !errors.Is(err, ErrFence) {
			t.Errorf("config %v accepted: %v", cfg, err)
		}
	}
	// Config values never appear in errors.
	_, err = ResolveFence(m, map[string]string{"host": "KELSOCANARY/x", "cloud": "cloud-1"})
	if err == nil || strings.Contains(err.Error(), "KELSOCANARY") {
		t.Errorf("error leaks the value: %v", err)
	}
}

func TestCheckFenceTemplate(t *testing.T) {
	fields := []ConfigField{{Name: "host"}}
	for _, ok := range []string{"https://api.github.com/", "https://{config.host}/rest/", "https://h.example/a/{config.host}/", "https://h.example:8443/x"} {
		if err := CheckFenceTemplate(ok, fields); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://api.github.com/", "https://api.github.com", "https://{config.other}/", "https://{host}/",
		"https://h.example/?q=1", "https://h.example/a/../", "https://u@h.example/", "https://h.example/{config.host",
		"https://h.example/#x",
	} {
		if err := CheckFenceTemplate(bad, fields); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// Every route of the test manifest, built into a URL under its slot's base, lies inside the resolved fence and
// matches back to its op.
func TestResolvedFenceHoldsRoutes(t *testing.T) {
	m := load(t, "github")
	f, _ := ResolveFence(m, nil)
	r, _ := NewRouter(m)
	b, err := r.Bind(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range m.Ops {
		for _, rt := range op.Routes {
			path := strings.NewReplacer("{owner}", "acme", "{repo}", "web", "{number}", "7").Replace(rt.Path)
			tg, err := b.URL(slotOf(rt), path, "")
			if err != nil {
				t.Fatal(err)
			}
			if !brokerlocal.InFence(f[slotOf(rt)], tg) {
				t.Errorf("%s %s outside the fence", op.ID, tg)
			}
			if m, err := b.MatchOp(OpRef(op), rt.Method, tg); err != nil || m.Op.ID != op.ID {
				t.Errorf("%s %s doesn't match back: %v", op.ID, tg, err)
			}
		}
	}
}

func FuzzResolveFence(f *testing.F) {
	m := load(f, "jira")
	f.Add("jira.acme.example", "cloud-1")
	f.Add("a/../b", "cloud-1/..")
	f.Fuzz(func(t *testing.T, host, cloud string) {
		fence, err := ResolveFence(m, map[string]string{"host": host, "cloud": cloud})
		if err != nil {
			return
		}
		for _, entries := range fence {
			for _, e := range entries {
				if err := brokerlocal.ValidateFenceEntry(e); err != nil {
					t.Fatalf("resolved an invalid entry %+v: %v", e, err)
				}
			}
		}
		atl := fence["default"][len(fence["default"])-1]
		if atl.Host != "api.atlassian.com" || !strings.HasPrefix(atl.PathPrefix, "/ex/jira/") || strings.Count(atl.PathPrefix, "/") != 4 {
			t.Fatalf("config escaped its segment: %+v", atl)
		}
	})
}

// A NARROW proposal that changes config passes only when the fence derived from the new config narrows and
// the private-allowed hosts don't grow.
func TestRecordNarrowingConfig(t *testing.T) {
	m := load(t, "jira")
	record := func(cfg map[string]string) brokerlocal.ConnectionRecord {
		f, err := ResolveFence(m, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return brokerlocal.ConnectionRecord{
			V: brokerlocal.Version, ID: "con_jira1", Connector: "jira", Major: 1, Config: cfg, Fence: f,
			Slots: Slots(m), Scope: brokerlocal.ScopeShared, Status: brokerlocal.StatusActive,
			Ceiling: brokerlocal.DefaultCreationCap(),
		}
	}
	prev := record(map[string]string{"host": "jira.acme.example", "cloud": "cloud-1"})
	if ok, f := RecordNarrowing(m, prev, prev); !ok {
		t.Fatalf("reflexive: %q", f)
	}
	// Changing the host with the old fence carried along: the derivation names another host.
	evil := prev
	evil.Config = map[string]string{"host": "evil.internal", "cloud": "cloud-1"}
	if ok, f := RecordNarrowing(m, prev, evil); ok || f != "config" {
		t.Fatalf("host change with the old fence: %v %q", ok, f)
	}
	// The same with the derived fence: the fence widens.
	if ok, _ := RecordNarrowing(m, prev, record(evil.Config)); ok {
		t.Fatal("host change with its derived fence")
	}
	// Plain IsNarrowing refuses every config change.
	if ok, f := brokerlocal.IsNarrowing(prev, evil); ok || f != "config" {
		t.Fatalf("IsNarrowing: %v %q", ok, f)
	}
	// Narrowing the fence without a config change still works.
	narrow := record(prev.Config)
	narrow.Fence = map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "jira.acme.example", PathPrefix: "/rest/api/"}}}
	if ok, f := RecordNarrowing(m, prev, narrow); !ok {
		t.Fatalf("fence narrowing: %q", f)
	}
}
