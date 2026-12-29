package attribution_test

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/attribution"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

var issueSubject = &manifest.WatchSubject{ID: "the issue's global id",
	Args: map[string]string{"project": "/project_id", "iid": "/iid", "repo": "{args.repo}"},
	Ops:  []string{"x.issue.close", "x.issue.note.create"}}

func TestSubjectArgs(t *testing.T) {
	item := json.RawMessage(`{"id": 9001, "iid": 118, "project_id": 42, "title": "t"}`)
	got, ok := attribution.SubjectArgs(issueSubject, map[string]any{"repo": "a/b"}, item)
	want := map[string]any{"project": int64(42), "iid": int64(118), "repo": "a/b"}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("SubjectArgs = %v, %v", got, ok)
	}
	for name, c := range map[string]struct {
		args map[string]any
		item string
	}{
		"missing arg":      {map[string]any{}, `{"iid": 1, "project_id": 2}`},
		"missing field":    {map[string]any{"repo": "a"}, `{"iid": 1}`},
		"fraction":         {map[string]any{"repo": "a"}, `{"iid": 1.5, "project_id": 2}`},
		"object":           {map[string]any{"repo": "a"}, `{"iid": {"x": 1}, "project_id": 2}`},
		"null":             {map[string]any{"repo": "a"}, `{"iid": null, "project_id": 2}`},
		"empty string":     {map[string]any{"repo": ""}, `{"iid": 1, "project_id": 2}`},
		"not json":         {map[string]any{"repo": "a"}, `{"iid": 1,`},
		"trailing":         {map[string]any{"repo": "a"}, `{"iid": 1, "project_id": 2} {}`},
		"too big":          {map[string]any{"repo": "a"}, `{"iid": 99999999999999999999, "project_id": 2}`},
		"arg not a scalar": {map[string]any{"repo": []any{"a"}}, `{"iid": 1, "project_id": 2}`},
	} {
		if got, ok := attribution.SubjectArgs(issueSubject, c.args, json.RawMessage(c.item)); ok {
			t.Errorf("%s: got %v", name, got)
		}
	}
	if _, ok := attribution.SubjectArgs(&manifest.WatchSubject{ID: "x"}, nil, item); ok {
		t.Error("a subject without args gives args")
	}
	arr := &manifest.WatchSubject{ID: "x", Args: map[string]string{"id": "/messages/0/id"}, Ops: []string{"x.get"}}
	if got, ok := attribution.SubjectArgs(arr, nil, json.RawMessage(`{"messages": [{"id": "m1"}]}`)); !ok || got["id"] != "m1" {
		t.Errorf("array pointer: %v %v", got, ok)
	}
	for _, it := range []string{`{"messages": []}`, `{"messages": [{"id": "m"}], "x": 1}`} {
		got, ok := attribution.SubjectArgs(arr, nil, json.RawMessage(it))
		if it == `{"messages": []}` && ok {
			t.Errorf("%s: %v", it, got)
		}
	}
	lead := &manifest.WatchSubject{ID: "x", Args: map[string]string{"id": "/a/01"}, Ops: []string{"x.get"}}
	if _, ok := attribution.SubjectArgs(lead, nil, json.RawMessage(`{"a": ["x", "y"]}`)); ok {
		t.Error("a leading-zero index resolved")
	}
}

func TestSurvives(t *testing.T) {
	args := map[string]any{"project": int64(42), "iid": int64(118), "repo": "a/b"}
	if !attribution.Survives(issueSubject, args, json.RawMessage(`{"iid": 118, "project_id": 42}`)) {
		t.Error("unchanged values don't survive")
	}
	for _, s := range []string{`{"iid": 118}`, `{"iid": "118", "project_id": 42}`, `{"iid": "[masked]", "project_id": 42}`, `null`, ``} {
		if attribution.Survives(issueSubject, args, json.RawMessage(s)) {
			t.Errorf("%s survives", s)
		}
	}
}

func TestKey(t *testing.T) {
	a := attribution.Key("con_1", "x.issue", map[string]string{"project": "42", "iid": "118"})
	b := attribution.Key("con_1", "x.issue", map[string]string{"iid": "118", "project": "42"})
	if a != b {
		t.Fatal("key depends on map order")
	}
	for _, k := range [][32]byte{
		attribution.Key("con_2", "x.issue", map[string]string{"project": "42", "iid": "118"}),
		attribution.Key("con_1", "x.mr", map[string]string{"project": "42", "iid": "118"}),
		attribution.Key("con_1", "x.issue", map[string]string{"project": "421", "iid": "18"}),
		attribution.Key("con_1", "x.issue", map[string]string{"project": "42", "iid": "118", "x": ""}),
	} {
		if k == a {
			t.Error("distinct subjects share a key")
		}
	}
}

func TestScalar(t *testing.T) {
	for v, want := range map[any]string{"a": "a", true: "true", int64(-3): "-3", float64(7): "7", json.Number("12"): "12", 5: "5", uint64(42): "42", uint32(7): "7"} {
		if got, ok := attribution.Scalar(v); !ok || got != want {
			t.Errorf("Scalar(%v) = %q, %v", v, got, ok)
		}
	}
	for _, v := range []any{"", 1.5, json.Number("1.0"), nil, []any{}, map[string]any{}, "\xff", float64(1 << 60), uint64(1 << 63)} {
		if got, ok := attribution.Scalar(v); ok {
			t.Errorf("Scalar(%v) = %q", v, got)
		}
	}
}

func TestViaOf(t *testing.T) {
	cases := []struct {
		p    core.Principal
		want attribution.Via
		ok   bool
	}{
		{core.Principal{ID: "agt_1", Kind: "agent", App: "app_1"}, attribution.Via{Kind: "agent", App: "app_1"}, true},
		{core.Principal{ID: "agt_1", Kind: "agent"}, attribution.Via{Kind: "agent"}, true},
		{core.Principal{ID: "usr_1", Kind: "user", App: "app_1"}, attribution.Via{Kind: "app", App: "app_1"}, true},
		{core.Principal{ID: "dev_1", Kind: "device"}, attribution.Via{Kind: "device"}, true},
		{core.Principal{ID: "usr_1", Kind: "user", ClientID: "pat_1"}, attribution.Via{Kind: "pat"}, true},
		{core.Principal{ID: "usr_1", Kind: "user", WebSession: "wss_1"}, attribution.Via{}, false},
		{core.Principal{ID: "usr_1", Kind: "user", ClientID: "cli"}, attribution.Via{}, false},
		{core.Principal{ID: "svc_1", Kind: "service"}, attribution.Via{}, false},
	}
	for _, c := range cases {
		if got, ok := attribution.ViaOf(c.p); ok != c.ok || got != c.want {
			t.Errorf("%+v: %+v %v", c.p, got, ok)
		}
	}
}

type plainKind struct{ kit.WatchKind }

type selfKind struct{ plainKind }

func (selfKind) IsSelf(account, actor string) bool { return account == "acct" && actor == "me" }

func TestIsSelf(t *testing.T) {
	one := &manifest.Manifest{Account: &manifest.Account{ID: manifest.Pointers{"/id"}}}
	two := &manifest.Manifest{Account: &manifest.Account{ID: manifest.Pointers{"/team_id", "/user_id"}}}
	cases := []struct {
		k              kit.WatchKind
		m              *manifest.Manifest
		account, actor string
		want           bool
	}{
		{plainKind{}, one, "42", "42", true},
		{plainKind{}, one, "42", "4", false},
		{plainKind{}, one, "T1:U1", "U1", false},
		{plainKind{}, two, "T1:U1", "U1", true},
		{plainKind{}, two, "T1:U1", "T1:U1", true},
		{plainKind{}, two, "T1:U1", "1:U1", false},
		{plainKind{}, two, "T1:U1", "T1", false},
		{plainKind{}, two, "U1", "U1", true},
		{plainKind{}, one, "", "", false},
		{plainKind{}, nil, "42", "", false},
		{selfKind{}, one, "acct", "me", true},
		{selfKind{}, one, "acct", "acct", false},
	}
	for _, c := range cases {
		if got := attribution.IsSelf(c.k, c.m, c.account, c.actor); got != c.want {
			t.Errorf("IsSelf(%T, %q, %q) = %v", c.k, c.account, c.actor, got)
		}
	}
}

func TestWriteKeys(t *testing.T) {
	m := &manifest.Manifest{ID: "x", Watches: map[string]manifest.WatchSpec{
		"x.issue.changed": {Subject: &manifest.WatchSubject{ID: "i", Args: map[string]string{"project": "/project_id", "iid": "/iid"},
			Ops: []string{"x.issue.close", "x.note.create"}}},
		"x.mr.changed": {Subject: &manifest.WatchSubject{ID: "m", Args: map[string]string{"project": "/project_id", "iid": "/iid"},
			Ops: []string{"x.mr.close", "x.note.create@2"}}},
		"x.feed.changed": {Subject: &manifest.WatchSubject{ID: "f"}},
	}}
	ix := attribution.NewIndex(m, nil)
	d := core.Descriptor{Connection: core.ConnectionRef{ID: "con_1", Connector: "x"},
		Op:   &core.OpRef{ID: "x.issue.close", Kind: "write"},
		Args: map[string]any{"project": float64(42), "iid": json.Number("118"), "body": "hi"}}
	keys := ix.WriteKeys(d)
	want := attribution.Key("con_1", "x.issue", map[string]string{"project": "42", "iid": "118"})
	if len(keys) != 1 || keys[0] != want {
		t.Fatalf("keys = %x", keys)
	}
	// A canonical target wins over the input value.
	d.Targets = map[string][]string{"project": {"42"}}
	d.Args["project"] = "group/proj"
	if keys := ix.WriteKeys(d); len(keys) != 1 || keys[0] != want {
		t.Fatalf("target: keys = %x", keys)
	}
	// An op two subjects name keys both items; "<id>@<version>" keys only calls of that version.
	d.Op.ID, d.Op.Version = "x.note.create", 2
	if keys := ix.WriteKeys(d); len(keys) != 2 {
		t.Fatalf("shared op: %d keys", len(keys))
	}
	d.Op.Version = 1
	if keys := ix.WriteKeys(d); len(keys) != 1 || keys[0] != want {
		t.Fatalf("another version: keys = %x", keys)
	}
	// A call without one of the fields, another connector's op, or no op: no key.
	delete(d.Args, "iid")
	if keys := ix.WriteKeys(d); len(keys) != 0 {
		t.Fatalf("missing field: %x", keys)
	}
	d.Connection.Connector = "y"
	if keys := ix.WriteKeys(d); len(keys) != 0 {
		t.Fatal("another connector's op is keyed")
	}
	d.Op = nil
	if keys := ix.WriteKeys(d); keys != nil {
		t.Fatal("no op is keyed")
	}
	var nilIx *attribution.Index
	if nilIx.WriteKeys(d) != nil {
		t.Fatal("nil index")
	}
}

func TestPick(t *testing.T) {
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	k := [32]byte{1}
	other := [32]byte{2}
	marks := []attribution.Mark{
		{Key: k, Client: "app_board", Via: attribution.Via{Kind: "app", App: "app_board"}, At: at},
		{Key: k, Client: "agt_1", Via: attribution.Via{Kind: "agent", App: "app_board"}, At: at.Add(-time.Minute)},
		{Key: k, Client: "agt_2", Via: attribution.Via{Kind: "agent"}, At: at.Add(-attribution.Window - time.Second)},
		{Key: other, Client: "dev_1", Via: attribution.Via{Kind: "device"}, At: at},
	}
	if v, ok := attribution.Pick(marks, k, at, "app_board"); !ok || v != (attribution.Via{Kind: "agent", App: "app_board"}) {
		t.Fatalf("Pick = %+v, %v", v, ok)
	}
	if v, ok := attribution.Pick(marks, k, at, "app_other"); !ok || v.Kind != "app" {
		t.Fatalf("newest: %+v, %v", v, ok)
	}
	if _, ok := attribution.Pick(marks, k, at.Add(time.Hour), "x"); ok {
		t.Fatal("a mark outside the window counts")
	}
	if _, ok := attribution.Pick(marks[:1], k, at, "app_board"); ok {
		t.Fatal("the subscriber's own write counts")
	}
	if v, ok := attribution.Pick(marks, k, at.Add(time.Minute), "app_board"); !ok || v.Kind != "agent" {
		t.Fatal("a mark at the edge of the window doesn't count")
	}
}

// FuzzSubjectArgs: untrusted items never panic, and any args come back as scalars that survive the item they
// came from.
func FuzzSubjectArgs(f *testing.F) {
	f.Add([]byte(`{"iid": 118, "project_id": 42}`), "a/b")
	f.Add([]byte(`{"iid": "x", "project_id": [1]}`), "")
	f.Add([]byte(`[{"iid":1}]`), "r")
	f.Fuzz(func(t *testing.T, item []byte, repo string) {
		args, ok := attribution.SubjectArgs(issueSubject, map[string]any{"repo": repo}, item)
		if !ok {
			return
		}
		if _, ok := attribution.Fields(args); !ok {
			t.Fatalf("args with a non-scalar: %v", args)
		}
		if !attribution.Survives(issueSubject, args, item) {
			t.Fatalf("args don't survive their own item: %v", args)
		}
	})
}
