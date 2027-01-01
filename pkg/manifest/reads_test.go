package manifest

import (
	"errors"
	"slices"
	"testing"
)

func opByID(t *testing.T, m *Manifest, id string) *Op {
	t.Helper()
	for i := range m.Ops {
		if m.Ops[i].ID == id {
			return &m.Ops[i]
		}
	}
	t.Fatalf("no op %s", id)
	return nil
}

// A declared read resolves only to a read op the caller lists; anything else is refused, whatever the manifest
// says, so a manifest that skipped Lint can't turn a declared read into a write.
func TestDeclaredRead(t *testing.T) {
	cases := []struct {
		name   string
		reads  []string
		mut    func(m *Manifest)
		ask    string
		want   error
		wantOp string
	}{
		{"declared read", []string{"github.issue.get"}, nil, "github.issue.get", nil, "github.issue.get"},
		{"one of several", []string{"github.repo.get", "github.issue.get"}, nil, "github.repo.get", nil, "github.repo.get"},
		{"not declared", []string{"github.issue.get"}, nil, "github.repo.get", ErrReadUndeclared, ""},
		{"nothing declared", nil, nil, "github.issue.get", ErrReadUndeclared, ""},
		{"empty name", []string{""}, nil, "", ErrReadUndeclared, ""},
		{"itself", []string{"github.pull.merge"}, nil, "github.pull.merge", ErrReadUndeclared, ""},
		{"unknown op", []string{"github.nothing.get"}, nil, "github.nothing.get", ErrReadUndeclared, ""},
		{"a write", []string{"github.issue.comment.create"}, nil, "github.issue.comment.create", ErrReadNotRead, ""},
		{"a delete", []string{"github.repo.delete"}, nil, "github.repo.delete", ErrReadNotRead, ""},
		{"a read with risk 2", []string{"github.issue.get"}, func(m *Manifest) { opByID(t, m, "github.issue.get").Risk = 2 },
			"github.issue.get", ErrReadNotRead, ""},
		{"a read with effects", []string{"github.issue.get"}, func(m *Manifest) {
			opByID(t, m, "github.issue.get").Effects = []string{EffectOutward}
		}, "github.issue.get", ErrReadNotRead, ""},
		{"a read with a write route", []string{"github.issue.get"}, func(m *Manifest) {
			o := opByID(t, m, "github.issue.get")
			o.Routes = append(o.Routes, Route{Method: "DELETE", Path: "/repos/{owner}/{repo}"})
		}, "github.issue.get", ErrReadNotRead, ""},
		{"a read without routes", []string{"github.issue.get"}, func(m *Manifest) { opByID(t, m, "github.issue.get").Routes = nil },
			"github.issue.get", ErrReadNotRead, ""},
		{"case matters", []string{"github.issue.get"}, nil, "GitHub.issue.get", ErrReadUndeclared, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := load(t, "github")
			if c.mut != nil {
				c.mut(&m)
			}
			caller := opByID(t, &m, "github.pull.merge")
			caller.Reads = c.reads
			got, err := m.DeclaredRead(*caller, c.ask)
			if !errors.Is(err, c.want) {
				t.Fatalf("err %v, want %v", err, c.want)
			}
			if c.want == nil && (got.ID != c.wantOp || got.Kind != KindRead) {
				t.Fatalf("resolved %s (%s)", got.ID, got.Kind)
			}
		})
	}
}

// With two versions of a read op, a declared read resolves to the newest.
func TestDeclaredReadNewestVersion(t *testing.T) {
	m := load(t, "github")
	v2 := *opByID(t, &m, "github.issue.get")
	v2.Version = 2
	m.Ops = append(m.Ops, v2)
	caller := opByID(t, &m, "github.pull.merge")
	caller.Reads = []string{"github.issue.get"}
	got, err := m.DeclaredRead(*caller, "github.issue.get")
	if err != nil || got.Version != 2 {
		t.Fatalf("resolved %s@%d (%v)", got.ID, got.Version, err)
	}
}

func TestLintReads(t *testing.T) {
	cases := []struct {
		code  string
		reads []string
		mut   func(m *Manifest)
	}{
		{"", []string{"github.issue.get", "github.repo.get"}, nil},
		{"op_reads_unknown", []string{"github.nothing.get"}, nil},
		{"op_reads_unknown", []string{"github.pull.merge"}, nil},
		{"op_reads_not_read", []string{"github.issue.comment.create"}, nil},
		{"op_reads_not_read", []string{"github.repo.delete"}, nil},
		{"op_reads_unique", []string{"github.issue.get", "github.issue.get"}, nil},
		{"op_reads_unique", []string{""}, nil},
		{"op_reads_count", []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, nil},
	}
	for _, c := range cases {
		m := load(t, "github")
		if c.mut != nil {
			c.mut(&m)
		}
		opByID(t, &m, "github.pull.merge").Reads = c.reads
		got := codes(Lint(m))
		switch {
		case c.code == "" && len(got) != 0:
			t.Errorf("%v: findings %v", c.reads, got)
		case c.code != "" && !slices.Contains(got, c.code):
			t.Errorf("%s: findings %v", c.code, got)
		}
	}
	// A read op declares no reads (lint), and DeclaredRead refuses one from a read op whatever the manifest says.
	m := load(t, "github")
	get := opByID(t, &m, "github.issue.get")
	get.Reads = []string{"github.repo.get"}
	if got := codes(Lint(m)); !slices.Contains(got, "op_reads_on_read") {
		t.Errorf("a read op declaring a read: %v", got)
	}
	if _, err := m.DeclaredRead(*get, "github.repo.get"); !errors.Is(err, ErrReadsOnRead) {
		t.Errorf("DeclaredRead from a read op: %v", err)
	}
}

// ReadOnly holds exactly when the op is a read with risk 1, no effects and only read routes (property over the
// routes and classes the methods allow).
func TestReadOnlyProperty(t *testing.T) {
	methods := append(slices.Clone(Methods), "TRACE", "")
	for _, kind := range []string{KindRead, KindWrite, "admin"} {
		for risk := 0; risk <= 4; risk++ {
			for _, eff := range [][]string{nil, {EffectOutward}} {
				for _, method := range methods {
					for _, readPost := range []bool{false, true} {
						op := Op{ID: "x.y.get", Version: 1, Kind: kind, Risk: risk, Effects: eff,
							Routes: []Route{{Method: "GET", Path: "/a"}, {Method: method, Path: "/b", ReadPost: readPost}}}
						read := method == "GET" || method == "HEAD" || (method == "POST" && readPost)
						want := kind == KindRead && risk == 1 && len(eff) == 0 && read
						if got := ReadOnly(op); got != want {
							t.Fatalf("ReadOnly(%s risk %d eff %v %s read_post %v) = %v", kind, risk, eff, method, readPost, got)
						}
					}
				}
			}
		}
	}
}

// A tool serves a declared read only while its mark says that it changes nothing: the broker holds the server to that mark.
func TestReadOnlyTool(t *testing.T) {
	for want, hints := range map[bool]map[string]bool{true: {"readOnlyHint": true}, false: {"destructiveHint": false}} {
		op := Op{ID: "x.y.get", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "GET", Path: "/a"}, {Tool: &ToolRoute{Name: "get", Hints: hints}}}}
		if ReadOnly(op) != want {
			t.Errorf("hints %v: %t", hints, !want)
		}
	}
}
