package brokerlocal

import (
	"errors"
	"slices"
	"testing"
)

func u16(v uint16) *uint16 { return &v }
func bptr(v bool) *bool    { return &v }

func entry(host, prefix string) FenceEntry {
	return FenceEntry{Scheme: "https", Host: host, PathPrefix: prefix}
}

func baseRecord() ConnectionRecord {
	return ConnectionRecord{
		V:         Version,
		ID:        "con_github1",
		Connector: "github",
		Major:     1,
		Config:    map[string]string{},
		Fence: map[string][]FenceEntry{
			SlotDefault: {entry("api.github.com", "/")},
			SlotOAuth:   {entry("github.com", "/login/oauth/access_token")},
		},
		Slots: []string{SlotApp, SlotDefault, SlotOAuth},
		Scope: ScopeShared,
		Ceiling: Ceiling{
			Access: AccessReadWrite,
			Ops:    []string{"github.*"},
			Raw:    TierRead,
			MCP:    TierDeny,
			Rate:   Rate{RPS: 5, Burst: 20, Concurrency: 4},
		},
		Status: StatusActive,
	}
}

func TestPatternCovers(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"*", "github.issue.get", true},
		{"*", "*", true},
		{"*", "github.*", true},
		{"github.*", "*", false},
		{"a.b.*", "a.b.c", true},
		{"a.b.*", "a.b.x.*", true},
		{"a.b.*", "a.b.x.y", true},
		{"a.b.*", "a.bc", false},
		{"a.b.*", "a.b", false},
		{"a.b.*", "a.*", false},
		{"github.issue.*", "github.issues.list", false},
		{"github.issue.get", "github.issue.get", true},
		{"github.issue.get", "github.issue.*", false},
		{"github.issue.get", "github.issue.getx", false},
	}
	for _, c := range cases {
		if got := PatternCovers(c.a, c.b); got != c.want {
			t.Errorf("PatternCovers(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
	for _, p := range []string{"", "*.*", "github.", ".github", "github.*.get", "github.is*", "Github.x", "github", "a..b", "github.issue.*.*", "1x.y"} {
		if ValidOpPattern(p) {
			t.Errorf("ValidOpPattern(%q) = true", p)
		}
	}
	if !OpsAllow([]string{"github.issue.*"}, "github.issue.comment.create@1") || OpsAllow([]string{"github.issue.*"}, "github.issues.list") {
		t.Error("OpsAllow")
	}
}

// The clipping examples of 06 Object formats.
func TestClipOpsDesignExamples(t *testing.T) {
	cases := []struct {
		p, c, want []string
	}{
		{[]string{"*"}, []string{"github.issue.*"}, []string{"github.issue.*"}},
		{[]string{"github.issue.get"}, []string{"*"}, []string{"github.issue.get"}},
		{[]string{"github.issue.*"}, []string{"github.pull.*"}, []string{}},
		{[]string{"github.*", "slack.chat.post"}, []string{"github.issue.*", "github.pull.get", "slack.*"}, []string{"github.issue.*", "github.pull.get", "slack.chat.post"}},
		{[]string{"*", "github.issue.get"}, []string{"github.issue.*"}, []string{"github.issue.*"}},
		{nil, []string{"*"}, []string{}},
	}
	for _, c := range cases {
		got := ClipOps(c.p, c.c)
		if got == nil || !slices.Equal(got, c.want) {
			t.Errorf("ClipOps(%v, %v) = %#v, want %v", c.p, c.c, got, c.want)
		}
	}
}

// Table tests from the narrowing table of 06 Object formats, one row per field.
func TestIsNarrowingDesignTable(t *testing.T) {
	type mut func(r *ConnectionRecord)
	cases := []struct {
		name  string
		mut   mut
		ok    bool
		field string
	}{
		{"equal", func(*ConnectionRecord) {}, true, ""},
		{"access read_write to read", func(r *ConnectionRecord) { r.Ceiling.Access = AccessRead }, true, ""},
		{"ops narrowed by prefix", func(r *ConnectionRecord) { r.Ceiling.Ops = []string{"github.issue.*", "github.pull.get"} }, true, ""},
		{"ops emptied", func(r *ConnectionRecord) { r.Ceiling.Ops = []string{} }, true, ""},
		{"ops widened to *", func(r *ConnectionRecord) { r.Ceiling.Ops = []string{"*"} }, false, "ceiling.ops"},
		{"ops other connector", func(r *ConnectionRecord) { r.Ceiling.Ops = []string{"slack.*"} }, false, "ceiling.ops"},
		{"raw read to deny", func(r *ConnectionRecord) { r.Ceiling.Raw = TierDeny }, true, ""},
		{"raw read to allow", func(r *ConnectionRecord) { r.Ceiling.Raw = TierAllow }, false, "ceiling.raw"},
		{"mcp deny to read", func(r *ConnectionRecord) { r.Ceiling.MCP = TierRead }, false, "ceiling.mcp"},
		{"root principals added", func(r *ConnectionRecord) { r.Ceiling.RootPrincipals = []string{"usr_a"} }, true, ""},
		{"rate lowered", func(r *ConnectionRecord) { r.Ceiling.Rate = Rate{RPS: 1, Burst: 1, Concurrency: 1} }, true, ""},
		{"rate burst raised", func(r *ConnectionRecord) { r.Ceiling.Rate.Burst = 21 }, false, "ceiling.rate.burst"},
		{"rps raised", func(r *ConnectionRecord) { r.Ceiling.Rate.RPS = 6 }, false, "ceiling.rate.rps"},
		{"concurrency raised", func(r *ConnectionRecord) { r.Ceiling.Rate.Concurrency = 5 }, false, "ceiling.rate.concurrency"},
		{"fence prefix extended at /", func(r *ConnectionRecord) {
			r.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", "/repos/acme/")}
		}, true, ""},
		{"fence exact under prefix", func(r *ConnectionRecord) { r.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", "/repos/acme")} }, true, ""},
		{"fence other host", func(r *ConnectionRecord) { r.Fence[SlotDefault] = []FenceEntry{entry("evil.example", "/")} }, false, "fence"},
		{"fence other port", func(r *ConnectionRecord) {
			r.Fence[SlotDefault] = []FenceEntry{{Scheme: "https", Host: "api.github.com", Port: u16(8443), PathPrefix: "/"}}
		}, false, "fence"},
		{"fence new slot", func(r *ConnectionRecord) { r.Fence["extra"] = []FenceEntry{entry("api.github.com", "/")} }, false, "fence"},
		{"fence slot dropped", func(r *ConnectionRecord) { delete(r.Fence, SlotOAuth) }, true, ""},
		{"fence exact extended", func(r *ConnectionRecord) {
			r.Fence[SlotOAuth] = []FenceEntry{entry("github.com", "/login/oauth/access_token/x")}
		}, false, "fence"},
		{"fence exact to prefix", func(r *ConnectionRecord) {
			r.Fence[SlotOAuth] = []FenceEntry{entry("github.com", "/login/oauth/access_token/")}
		}, false, "fence"},
		// Without a manifest every config change is refused, even with a fence that narrows.
		{"config changed, fence narrows", func(r *ConnectionRecord) {
			r.Config = map[string]string{"org": "acme"}
			r.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", "/orgs/acme/")}
		}, false, "config"},
		{"config changed, fence unchanged", func(r *ConnectionRecord) { r.Config = map[string]string{"host": "evil.internal"} }, false, "config"},
		{"status active to disabled", func(r *ConnectionRecord) { r.Status = StatusDisabled }, true, ""},
		{"slots changed", func(r *ConnectionRecord) { r.Slots = []string{SlotDefault, SlotOAuth} }, false, "slots"},
		{"slots reordered", func(r *ConnectionRecord) { r.Slots = []string{SlotOAuth, SlotDefault, SlotApp} }, true, ""},
		{"connector changed", func(r *ConnectionRecord) { r.Connector = "slack" }, false, "connector"},
		{"major changed", func(r *ConnectionRecord) { r.Major = 2 }, false, "major"},
		{"scope changed", func(r *ConnectionRecord) { r.Scope = ScopePersonal; r.Owner = "usr_a" }, false, "scope"},
		{"account set", func(r *ConnectionRecord) { r.Account = "1234" }, false, "account"},
		{"allow_shared_account set", func(r *ConnectionRecord) { r.AllowSharedAccount = bptr(false) }, false, "allow_shared_account"},
		{"id changed", func(r *ConnectionRecord) { r.ID = "con_other" }, false, "id"},
		{"invalid access", func(r *ConnectionRecord) { r.Ceiling.Access = "admin" }, false, "ceiling.access"},
	}
	for _, c := range cases {
		next := cloneRecord(baseRecord())
		c.mut(&next)
		ok, field := IsNarrowing(baseRecord(), next)
		if ok != c.ok || field != c.field {
			t.Errorf("%s: IsNarrowing = %v %q, want %v %q", c.name, ok, field, c.ok, c.field)
		}
	}
}

func TestIsNarrowingStatusAndRootsWidening(t *testing.T) {
	prev := baseRecord()
	prev.Status = StatusDisabled
	prev.Ceiling.RootPrincipals = []string{"usr_a", "usr_b"}
	next := cloneRecord(prev)
	next.Status = StatusActive
	if ok, f := IsNarrowing(prev, next); ok || f != "status" {
		t.Errorf("re-enable over the tunnel: %v %q", ok, f)
	}
	next = cloneRecord(prev)
	next.Ceiling.RootPrincipals = nil
	if ok, f := IsNarrowing(prev, next); ok || f != "ceiling.root_principals" {
		t.Errorf("removing root principals: %v %q", ok, f)
	}
	next.Ceiling.RootPrincipals = []string{"usr_b"}
	if ok, _ := IsNarrowing(prev, next); !ok {
		t.Error("subset of root principals must narrow")
	}
	next.Ceiling.RootPrincipals = []string{"usr_c"}
	if ok, f := IsNarrowing(prev, next); ok || f != "ceiling.root_principals" {
		t.Errorf("other root principal: %v %q", ok, f)
	}
}

func TestSettingsNarrowing(t *testing.T) {
	prev := BrokerSettings{V: Version, CreationCap: DefaultCreationCap(), MaxInflight: 32}
	next := prev
	next.MaxInflight = 16
	if ok, _ := SettingsNarrowing(prev, next); !ok {
		t.Error("lower max_inflight must narrow")
	}
	next.MaxInflight = 33
	if ok, f := SettingsNarrowing(prev, next); ok || f != "max_inflight" {
		t.Errorf("higher max_inflight: %v %q", ok, f)
	}
	next = prev
	next.CreationCap.Access = AccessReadWrite
	if ok, f := SettingsNarrowing(prev, next); ok || f != "creation_cap.access" {
		t.Errorf("wider cap: %v %q", ok, f)
	}
	next = prev
	next.MaxInflight = 0
	if ok, f := SettingsNarrowing(prev, next); ok || f != "max_inflight" {
		t.Errorf("invalid next: %v %q", ok, f)
	}
}

func TestClipDefaultCap(t *testing.T) {
	// A connection created over the tunnel with a wide ceiling is clipped to the default creation cap.
	p := baseRecord()
	p.Ceiling = Ceiling{Access: AccessReadWrite, Ops: []string{"*"}, Raw: TierAllow, MCP: TierAllow, Rate: Rate{RPS: 100, Burst: 100, Concurrency: 100}}
	got, clipped, err := Clip(p, DefaultCreationCap())
	if err != nil || !clipped {
		t.Fatalf("Clip: %v clipped=%v", err, clipped)
	}
	want := DefaultCreationCap()
	if got.Ceiling.Access != want.Access || got.Ceiling.Raw != want.Raw || got.Ceiling.MCP != want.MCP ||
		got.Ceiling.Rate != want.Rate || !slices.Equal(got.Ceiling.Ops, []string{"*"}) {
		t.Fatalf("clipped ceiling %+v", got.Ceiling)
	}
	// A proposal already inside the cap is applied unchanged.
	q := baseRecord()
	q.Ceiling = Ceiling{Access: AccessRead, Ops: []string{"github.issue.get"}, Raw: TierDeny, MCP: TierDeny, Rate: Rate{RPS: 1, Burst: 2, Concurrency: 1}}
	got, clipped, err = Clip(q, DefaultCreationCap())
	if err != nil || clipped || !slices.Equal(got.Ceiling.Ops, q.Ceiling.Ops) {
		t.Fatalf("inside the cap: %+v clipped=%v err=%v", got.Ceiling, clipped, err)
	}
	// A rewrite that allows the same is still reported as clipped.
	r := baseRecord()
	r.Ceiling = Ceiling{Access: AccessRead, Ops: []string{"github.*", "github.issue.get"}, Raw: TierDeny, MCP: TierDeny, Rate: Rate{RPS: 1, Burst: 2, Concurrency: 1}}
	got, clipped, err = Clip(r, Ceiling{Access: AccessReadWrite, Ops: []string{"*"}, Raw: TierAllow, MCP: TierAllow, Rate: Rate{RPS: 9, Burst: 9, Concurrency: 9}})
	if err != nil || !clipped || !slices.Equal(got.Ceiling.Ops, []string{"github.*"}) {
		t.Fatalf("rewritten ops: %v clipped=%v err=%v", got.Ceiling.Ops, clipped, err)
	}
	// A CREATE carrying the account pin is refused.
	for _, mut := range []func(*ConnectionRecord){
		func(r *ConnectionRecord) { r.Account = "acc_1" },
		func(r *ConnectionRecord) { b := true; r.AllowSharedAccount = &b },
	} {
		a := q
		mut(&a)
		if _, _, err := Clip(a, DefaultCreationCap()); !errors.Is(err, ErrInvalidObject) {
			t.Errorf("CREATE with account fields: %v", err)
		}
	}
	// Disjoint root principals can't be expressed.
	q.Ceiling.RootPrincipals = []string{"usr_a"}
	limit := DefaultCreationCap()
	limit.RootPrincipals = []string{"usr_b"}
	if _, _, err := Clip(q, limit); err == nil {
		t.Fatal("disjoint root principals must fail")
	}
}

func cloneRecord(r ConnectionRecord) ConnectionRecord {
	out := r
	out.Config = make(map[string]string, len(r.Config))
	for k, v := range r.Config {
		out.Config[k] = v
	}
	out.Fence = make(map[string][]FenceEntry, len(r.Fence))
	for k, v := range r.Fence {
		out.Fence[k] = slices.Clone(v)
	}
	out.Slots = slices.Clone(r.Slots)
	out.Ceiling.Ops = slices.Clone(r.Ceiling.Ops)
	out.Ceiling.RootPrincipals = slices.Clone(r.Ceiling.RootPrincipals)
	return out
}

func TestIsNarrowingDerived(t *testing.T) {
	// derive puts the org from config into the default fence: "/orgs/<org>/", or "/" without an org.
	derive := func(c map[string]string) (map[string][]FenceEntry, error) {
		prefix := "/"
		if org, ok := c["org"]; ok {
			prefix = "/orgs/" + org + "/"
		}
		return map[string][]FenceEntry{
			SlotDefault: {entry("api.github.com", prefix)},
			SlotOAuth:   {entry("github.com", "/login/oauth/access_token")},
		}, nil
	}
	prev := baseRecord()
	next := cloneRecord(prev)
	next.Config = map[string]string{"org": "acme"}
	next.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", "/orgs/acme/")}
	if ok, f := IsNarrowingDerived(prev, next, derive); !ok {
		t.Fatalf("config narrowing the derived fence: %q", f)
	}
	// The proposal's fence may be narrower than the derivation, never wider or elsewhere.
	next.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", "/orgs/acme/repos/")}
	if ok, f := IsNarrowingDerived(prev, next, derive); !ok {
		t.Fatalf("fence inside the derivation: %q", f)
	}
	next.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", "/orgs/other/")}
	if ok, f := IsNarrowingDerived(prev, next, derive); ok || f != "config" {
		t.Fatalf("fence outside the derivation: %v %q", ok, f)
	}
	// From a narrowed record, a config whose derivation is wider than the stored fence is refused, even when the
	// proposal carries the old fence.
	narrowed := cloneRecord(next)
	narrowed.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", "/orgs/acme/")}
	wider := cloneRecord(narrowed)
	wider.Config = map[string]string{}
	if ok, f := IsNarrowingDerived(narrowed, wider, derive); ok || f != "config" {
		t.Fatalf("config widening the derivation: %v %q", ok, f)
	}
	if ok, f := IsNarrowingDerived(prev, next, nil); ok || f != "config" {
		t.Fatalf("nil derive: %v %q", ok, f)
	}
	// Equal config: same as IsNarrowing.
	same := cloneRecord(prev)
	same.Status = StatusDisabled
	if ok, _ := IsNarrowingDerived(prev, same, derive); !ok {
		t.Fatal("equal config")
	}
}

// The design's table (06) lists old "/repos" → new "/repos/acme" as narrowing. That row is intentionally refused:
// an entry without a trailing "/" is exact (09, the token endpoint), so it narrows only to itself. The requested
// doc fix replaces the row with old "/repos/" → new "/repos/acme/" or "/repos/acme".
func TestIsNarrowingExactEntryDesignRowRefused(t *testing.T) {
	prev := baseRecord()
	prev.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", "/repos")}
	next := cloneRecord(prev)
	next.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", "/repos/acme")}
	if ok, f := IsNarrowing(prev, next); ok || f != "fence" {
		t.Fatalf("exact /repos -> /repos/acme: %v %q", ok, f)
	}
	prev.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", "/repos/")}
	for _, p := range []string{"/repos/acme/", "/repos/acme"} {
		next.Fence[SlotDefault] = []FenceEntry{entry("api.github.com", p)}
		if ok, f := IsNarrowing(prev, next); !ok {
			t.Errorf("prefix /repos/ -> %s: %q", p, f)
		}
	}
}

// Fence slots must be listed in slots, and the app slot has no fence.
func TestValidateRecordFenceSlots(t *testing.T) {
	r := baseRecord()
	r.Slots = []string{SlotApp, SlotDefault}
	if err := ValidateRecord(r); !errors.Is(err, ErrInvalidObject) {
		t.Errorf("fence slot missing from slots: %v", err)
	}
	r = baseRecord()
	r.Fence[SlotApp] = []FenceEntry{entry("api.github.com", "/app/")}
	if err := ValidateRecord(r); !errors.Is(err, ErrInvalidObject) {
		t.Errorf("fence for the app slot: %v", err)
	}
	if err := ValidateRecord(baseRecord()); err != nil {
		t.Errorf("base record: %v", err)
	}
}
