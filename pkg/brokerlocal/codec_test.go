package brokerlocal

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"viakelso.com/kelso/pkg/netguard"
)

func TestRecordRoundTrip(t *testing.T) {
	r := baseRecord()
	r.Fence[SlotDefault] = append(r.Fence[SlotDefault], FenceEntry{Scheme: "https", Host: "uploads.github.com", Port: u16(8443), PathPrefix: "/"})
	r.Ceiling.RootPrincipals = []string{"usr_a"}
	r.AllowSharedAccount = bptr(true)
	r.Account = "583231"
	b, err := Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRecord(b)
	if err != nil {
		t.Fatalf("DecodeRecord: %v", err)
	}
	again, _ := Marshal(got)
	if hex.EncodeToString(again) != hex.EncodeToString(b) {
		t.Fatal("round trip changed the encoding")
	}
}

// Nil containers encode as empty, never null, so Go-built and decoded records hash the same.
func TestNilContainersEncodeEmpty(t *testing.T) {
	r := baseRecord()
	r.Config = nil
	r.Ceiling.Ops = nil
	a, _ := RecordDigest(r)
	r.Config = map[string]string{}
	r.Ceiling.Ops = []string{}
	b, _ := RecordDigest(r)
	if a != b {
		t.Fatal("nil and empty containers hash differently")
	}
	enc, _ := Marshal(r)
	if _, err := DecodeRecord(enc); err != nil {
		t.Fatalf("empty containers: %v", err)
	}
}

func mustEnc(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeRecordRefuses(t *testing.T) {
	good, _ := Marshal(baseRecord())
	var m map[string]any
	if err := cbor.Unmarshal(good, &m); err != nil {
		t.Fatal(err)
	}
	with := func(k string, v any) []byte {
		c := map[string]any{}
		for kk, vv := range m {
			c[kk] = vv
		}
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
		b, err := Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := map[string][]byte{
		"unknown field":      with("x", "y"),
		"missing config":     with("config", nil),
		"missing status":     with("status", nil),
		"null config":        with("config", cbor.RawMessage{0xf6}),
		"wrong version":      with("v", 2),
		"bad id":             with("id", "usr_x"),
		"unknown status":     with("status", "paused"),
		"empty root list":    with("ceiling", map[string]any{"access": "read", "ops": []string{}, "raw": "deny", "mcp": "deny", "root_principals": []string{}, "rate": map[string]any{"rps": 1, "burst": 1, "concurrency": 1}}),
		"port 443":           with("fence", map[string]any{"default": []any{map[string]any{"scheme": "https", "host": "api.github.com", "port": 443, "path_prefix": "/"}}}),
		"http fence":         with("fence", map[string]any{"default": []any{map[string]any{"scheme": "http", "host": "api.github.com", "path_prefix": "/"}}}),
		"dot segment fence":  with("fence", map[string]any{"default": []any{map[string]any{"scheme": "https", "host": "api.github.com", "path_prefix": "/a/../"}}}),
		"upper host fence":   with("fence", map[string]any{"default": []any{map[string]any{"scheme": "https", "host": "API.github.com", "path_prefix": "/"}}}),
		"shared with owner":  with("owner", "usr_a"),
		"personal no owner":  with("scope", ScopePersonal),
		"non-deterministic":  mustEnc(t, m), // default encoding: map keys not in core deterministic order
		"trailing bytes":     append(append([]byte{}, good...), 0x00),
		"empty":              {},
		"not a map":          {0x01},
		"indefinite map":     {0xbf, 0xff},
		"tagged":             append([]byte{0xc0}, good...),
		"oversize":           make([]byte, MaxObjectBytes+1),
		"duplicate map keys": {0xa2, 0x61, 0x76, 0x01, 0x61, 0x76, 0x01},
	}
	for name, b := range cases {
		if name == "non-deterministic" && string(b) == string(good) {
			continue // the default encoder happened to sort like core deterministic
		}
		if _, err := DecodeRecord(b); !errors.Is(err, ErrInvalidObject) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestDecodeSettings(t *testing.T) {
	s := BrokerSettings{V: Version, CreationCap: DefaultCreationCap(), MaxInflight: 32}
	b, _ := Marshal(s)
	got, err := DecodeSettings(b)
	if err != nil || got.MaxInflight != 32 {
		t.Fatalf("DecodeSettings: %+v %v", got, err)
	}
	s.MaxInflight = 0
	b, _ = Marshal(s)
	if _, err := DecodeSettings(b); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("max_inflight 0: %v", err)
	}
}

// Fixed digests: a change to the encoding or the digest construction must be deliberate.
func TestDigestVectors(t *testing.T) {
	d, err := RecordDigest(baseRecord())
	if err != nil {
		t.Fatal(err)
	}
	s, err := SettingsDigest(BrokerSettings{V: Version, CreationCap: DefaultCreationCap(), MaxInflight: 32})
	if err != nil {
		t.Fatal(err)
	}
	state, err := StateDigest([]ObjectDigest{s, d}, []ManifestDigest{{ID: "slack", Version: "1.0.0"}, {ID: "github", Version: "1.0.0", Digest: [32]byte{1}}}, [32]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{
		"record":   hex.EncodeToString(d.SHA256[:]),
		"settings": hex.EncodeToString(s.SHA256[:]),
		"state":    hex.EncodeToString(state[:]),
	}
	want := map[string]string{
		"record":   recordDigestHex,
		"settings": settingsDigestHex,
		"state":    stateDigestHex,
	}
	for k := range want {
		if got[k] != want[k] {
			t.Errorf("%s digest = %s, want %s", k, got[k], want[k])
		}
	}
	// Order of the inputs doesn't matter; duplicates are refused.
	state2, _ := StateDigest([]ObjectDigest{d, s}, []ManifestDigest{{ID: "github", Version: "1.0.0", Digest: [32]byte{1}}, {ID: "slack", Version: "1.0.0"}}, [32]byte{2})
	if state2 != state {
		t.Error("state digest depends on input order")
	}
	if _, err := StateDigest([]ObjectDigest{d, d}, nil, [32]byte{}); !errors.Is(err, ErrDuplicateObject) {
		t.Errorf("duplicate: %v", err)
	}
}

const (
	recordDigestHex   = "f17b7f4eee027a2c894b02de0883115e85e198846bd8c9913dce1f8feab6bd30"
	settingsDigestHex = "4b6d89eea0b988a7d5def6dbd792af7573620a1bdee0015790e27226142593f6"
	stateDigestHex    = "8621b7e2fa3aefdbda59c602e72504a5e7cb019607ec76dbc343ae1f58581640"
)

// A fence entry is a prefix match on the parsed URL: no userinfo, no sibling paths. A token endpoint on another host
// gets that exact URL in the fence, not its host or a prefix of it.
func TestInFence(t *testing.T) {
	fence := []FenceEntry{entry("acme.atlassian.net", "/rest/"), entry("api.atlassian.com", "/ex/jira/cloud-1/")}
	in := func(u string) bool {
		tg, err := netguard.ParseURL(u)
		return err == nil && InFence(fence, tg)
	}
	for _, u := range []string{"https://acme.atlassian.net/rest/api/3/myself", "https://api.atlassian.com/ex/jira/cloud-1/rest/api/3/myself", "https://acme.atlassian.net/rest/api/3/issue/ABC-1"} {
		if !in(u) {
			t.Errorf("%s: not in fence", u)
		}
	}
	for _, u := range []string{
		"https://acme.atlassian.net/restx/api", "https://acme.atlassian.net.evil.example/rest/api",
		"https://user@acme.atlassian.net/rest/api", "http://acme.atlassian.net/rest/api",
		"https://api.atlassian.com/ex/jira/cloud-2/rest/api/3/myself", "https://acme.atlassian.net/rest/../admin",
		"https://acme.atlassian.net:8443/rest/api", "https://acme.atlassian.net/rest/api/3/issue/..;/..;/secure/Dashboard.jspa",
		"https://acme.atlassian.net/rest/api/3/%2e%2e;/x", "https://acme.atlassian.net/rest/api/3/.;/myself",
		"https://acme.atlassian.net/rest/api/3/issue/ABC-1;jsessionid=1", "https://acme.atlassian.net/rest/api/3/%2E%2E/x",
		"https://acme.atlassian.net/rest", "https://ACME.atlassian.net/rest/../x",
	} {
		if in(u) {
			t.Errorf("%s: in fence", u)
		}
	}
	token := []FenceEntry{entry("api.example.test", "/api/"), entry("login.elsewhere.example", "/oauth/token")}
	for _, p := range []string{"authorize", "token/", "token/revoke"} {
		tg, _ := netguard.ParseURL("https://login.elsewhere.example/oauth/" + p)
		if InFence(token, tg) {
			t.Errorf("token fence holds %s", p)
		}
	}
	tg, _ := netguard.ParseURL("https://login.elsewhere.example/oauth/token")
	if !InFence(token, tg) {
		t.Error("token fence must hold the exact token URL")
	}
	// The query is not part of the fence; an explicit default port is the same URL.
	tg, _ = netguard.ParseURL("https://acme.atlassian.net:443/rest/api?jql=x")
	if !InFence(fence, tg) {
		t.Error("default port and query")
	}
}

func FuzzDecodeRecord(f *testing.F) {
	good, _ := Marshal(baseRecord())
	f.Add(good)
	s, _ := Marshal(BrokerSettings{V: Version, CreationCap: DefaultCreationCap(), MaxInflight: 32})
	f.Add(s)
	f.Add([]byte{0xa1, 0x61, 0x76, 0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := DecodeRecord(b); err == nil {
			again, err := Marshal(r)
			if err != nil || string(again) != string(b) {
				t.Fatal("accepted a record that doesn't re-encode to the same bytes")
			}
			if err := ValidateRecord(r); err != nil {
				t.Fatalf("accepted an invalid record: %v", err)
			}
			if ok, f := IsNarrowing(r, r); !ok {
				t.Fatalf("accepted record not narrowing to itself at %s", f)
			}
		}
		if st, err := DecodeSettings(b); err == nil {
			if ok, f := SettingsNarrowing(st, st); !ok {
				t.Fatalf("accepted settings not narrowing to themselves at %s", f)
			}
		}
	})
}

func FuzzInFence(f *testing.F) {
	f.Add("api.github.com", "/repos/", "https://api.github.com/repos/acme/x?y=1")
	f.Add("github.com", "/login/oauth/access_token", "https://github.com/login/oauth/access_token/x")
	f.Add("h.example", "/a/", "https://h.example/a/%2e%2e/b")
	f.Fuzz(func(t *testing.T, host, prefix, rawURL string) {
		e := entry(host, prefix)
		if ValidateFenceEntry(e) != nil {
			return
		}
		tg, err := netguard.ParseURL(rawURL)
		if err != nil {
			return
		}
		if !InFence([]FenceEntry{e}, tg) {
			return
		}
		if tg.Host != host || tg.Port != 0 {
			t.Fatalf("held URL on another origin: %s", tg)
		}
		if len(tg.Path) < len(prefix) || tg.Path[:len(prefix)] != prefix {
			t.Fatalf("held path %q outside prefix %q", tg.Path, prefix)
		}
		if prefix[len(prefix)-1] != '/' && tg.Path != prefix {
			t.Fatalf("exact entry %q held %q", prefix, tg.Path)
		}
		// The entry made from a held URL is covered by the entry that held it.
		if !EntryCovers(e, FenceEntryOf(netguard.Target{Host: tg.Host, Port: tg.Port, Path: tg.Path})) {
			t.Fatalf("EntryCovers disagrees with InFence for %s", tg)
		}
	})
}

// TestDecodeArgs: a source's canonical arguments decode back to the map they were encoded from, nested maps with
// string keys; anything not a strict dCBOR map is refused.
func TestDecodeArgs(t *testing.T) {
	in := map[string]any{"channel": "C0KELSOGEN", "team": "T0KELSO01", "n": int64(-3), "deep": map[string]any{"a": []any{"x", true}}}
	b, err := Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeArgs(b)
	if err != nil {
		t.Fatal(err)
	}
	if got["channel"] != "C0KELSOGEN" || got["team"] != "T0KELSO01" || got["n"] != int64(-3) {
		t.Errorf("args %v", got)
	}
	if d, ok := got["deep"].(map[string]any); !ok || len(d["a"].([]any)) != 2 {
		t.Errorf("nested %v", got["deep"])
	}
	for _, bad := range [][]byte{nil, {0x80}, {0xa1, 0x01, 0x02}, append(b, 0x00), {0xa1, 0x61, 'a', 0xa1, 0x01, 0x02}} {
		if _, err := DecodeArgs(bad); err == nil {
			t.Errorf("% x decoded", bad)
		}
	}
}
