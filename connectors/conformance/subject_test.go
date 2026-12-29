package conformance_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/pkg/manifest"
)

func gitlabManifest(t *testing.T) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(gitlab.ID, gitlab.Major)
	if err != nil {
		t.Fatal(err)
	}
	var m manifest.Manifest
	dec := json.NewDecoder(bytes.NewReader(mf.JSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestLintSubjects checks the subject lint against the connector's Go side: the first-party manifest is clean, and
// each way a subject can disagree with the ops, the item or the arguments is found.
func TestLintSubjects(t *testing.T) {
	if p := conformance.LintSubjects(gitlab.Connector(), gitlabManifest(t)); len(p) != 0 {
		t.Fatalf("first-party gitlab: %v", p)
	}
	const kind = "gitlab.issue.changed"
	cases := []struct {
		want string
		mut  func(s *manifest.WatchSubject)
	}{
		{"has no input field note", func(s *manifest.WatchSubject) { s.Args["note"] = "/iid" }},
		{"is not a field of", func(s *manifest.WatchSubject) { s.Args["iid"] = "/number" }},
		{"is not an argument of the kind", func(s *manifest.WatchSubject) { s.Args["project"] = "{args.owner}" }},
		{"input iid is [integer], the subject's source is [string]", func(s *manifest.WatchSubject) { s.Args["iid"] = "/title" }},
		{"not a string, integer or boolean", func(s *manifest.WatchSubject) { s.Args["iid"] = "/labels" }},
		{"is not an op of the connector", func(s *manifest.WatchSubject) { s.Ops = append(s.Ops, "gitlab.issue.delete") }},
		{"has no input field iid", func(s *manifest.WatchSubject) { s.Ops = append(s.Ops, "gitlab.project.get") }},
		{"gitlab.issue.list@9 is not an op of the connector", func(s *manifest.WatchSubject) { s.Ops = append(s.Ops, "gitlab.issue.list@9") }},
		{"has no input field iid", func(s *manifest.WatchSubject) { s.Ops = append(s.Ops, "gitlab.project.get@1") }},
	}
	for _, c := range cases {
		m := gitlabManifest(t)
		w := m.Watches[kind]
		s := *w.Subject
		s.Args = map[string]string{}
		for k, v := range w.Subject.Args {
			s.Args[k] = v
		}
		s.Ops = append([]string(nil), w.Subject.Ops...)
		c.mut(&s)
		w.Subject = &s
		m.Watches[kind] = w
		got := conformance.LintSubjects(gitlab.Connector(), m)
		if !strings.Contains(strings.Join(got, "\n"), c.want) {
			t.Errorf("want %q, got %v", c.want, got)
		}
	}
}
