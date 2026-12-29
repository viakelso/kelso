package manifest

import (
	"slices"
	"strings"
	"testing"
)

func withSubject(t *testing.T, s *WatchSubject) Manifest {
	t.Helper()
	m := load(t, "watches")
	w := m.Watches["sample.issue.changed"]
	w.Subject = s
	m.Watches["sample.issue.changed"] = w
	return m
}

func TestSubjectLintsClean(t *testing.T) {
	ok := []*WatchSubject{
		{ID: "the issue's numeric id"},
		{ID: "the issue's numeric id", Args: map[string]string{"project": "{args.project}", "iid": "/iid"},
			Ops: []string{"sample.issue.list"}},
		{ID: "the issue's numeric id", Args: map[string]string{"project": "{args.project}", "iid": "/iid"},
			Ops: []string{"sample.issue.list@1"}},
	}
	for _, s := range ok {
		if fs := Lint(withSubject(t, s)); len(fs) != 0 {
			t.Errorf("%+v: %v", s, fs)
		}
	}
}

func TestSubjectLintRules(t *testing.T) {
	args := map[string]string{"project": "{args.project}"}
	ops := []string{"sample.issue.list"}
	cases := []struct {
		code string
		s    WatchSubject
	}{
		{"watch_subject_id", WatchSubject{}},
		{"watch_subject_id", WatchSubject{ID: "two\nlines"}},
		{"watch_subject_id", WatchSubject{ID: strings.Repeat("x", MaxSubjectID+1)}},
		{"watch_subject_args", WatchSubject{ID: "x", Args: args}},
		{"watch_subject_args", WatchSubject{ID: "x", Ops: ops}},
		{"watch_subject_args", WatchSubject{ID: "x", Args: map[string]string{"Project": "/p"}, Ops: ops}},
		{"watch_subject_source", WatchSubject{ID: "x", Args: map[string]string{"project": "project"}, Ops: ops}},
		{"watch_subject_source", WatchSubject{ID: "x", Args: map[string]string{"project": "{args.Project}"}, Ops: ops}},
		{"watch_subject_source", WatchSubject{ID: "x", Args: map[string]string{"project": "{args.project"}, Ops: ops}},
		{"watch_subject_source", WatchSubject{ID: "x", Args: map[string]string{"project": ""}, Ops: ops}},
		{"watch_subject_source", WatchSubject{ID: "x", Args: map[string]string{"project": "/a~2"}, Ops: ops}},
		{"watch_subject_ops", WatchSubject{ID: "x", Args: args, Ops: []string{"sample.issue.list", "sample.issue.list"}}},
		{"watch_subject_op_unknown", WatchSubject{ID: "x", Args: args, Ops: []string{"sample.issue.get"}}},
		{"watch_subject_op_unknown", WatchSubject{ID: "x", Args: args, Ops: []string{"sample.issue.list@2"}}},
		{"watch_subject_op_unknown", WatchSubject{ID: "x", Args: args, Ops: []string{"sample.issue.list@x"}}},
		{"watch_subject_ops", WatchSubject{ID: "x", Args: args, Ops: []string{"sample.issue.list", "sample.issue.list@1"}}},
		{"watch_subject_ops", WatchSubject{ID: "x", Args: args, Ops: []string{"sample.issue.list@1", "sample.issue.list"}}},
	}
	for _, c := range cases {
		got := codes(Lint(withSubject(t, &c.s)))
		if !slices.Contains(got, c.code) {
			t.Errorf("%+v: want %s, got %v", c.s, c.code, got)
		}
	}
}

func TestParseSubjectSource(t *testing.T) {
	for in, want := range map[string]SubjectSource{
		"{args.project}": {Arg: "project"},
		"/iid":           {Pointer: "/iid"},
		"/a/0/b~1c":      {Pointer: "/a/0/b~1c"},
	} {
		if got, ok := ParseSubjectSource(in); !ok || got != want {
			t.Errorf("%q: %+v %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "iid", "{args.}", "{args.a b}", "{args.x}y", "{cursor.since}"} {
		if _, ok := ParseSubjectSource(in); ok {
			t.Errorf("%q parsed", in)
		}
	}
}
