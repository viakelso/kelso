package release

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
)

func testProvenanceInput() ProvenanceInput {
	return ProvenanceInput{
		Version: "v0.2.0-a.1", Source: Source{URI: "git+https://github.com/viakelso/kelso", Commit: commit},
		Epoch: 1765000000, Builder: "urn:kelso:release-builder:local",
		Platforms: []string{"linux/arm64", "linux/amd64"}, Toolchain: map[string]string{"go": "go1.27.4", "node": "v24.13.1"},
		Base: BaseRef{Registry: "gcr.io", Repository: "distroless/static-debian12", Tag: "nonroot", Digest: "sha256:" + hexB},
		Subjects: []ResourceDescriptor{
			{Name: "linux_amd64/kelso", Digest: map[string]string{"sha256": hexA}},
			{Name: "compose/compose.yaml", Digest: map[string]string{"sha256": hexB}},
		},
	}
}

func TestMakeProvenance(t *testing.T) {
	in := testProvenanceInput()
	a, err := MakeProvenance(in)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(in.Subjects)
	slices.Reverse(in.Platforms)
	b, err := MakeProvenance(in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("provenance depends on input order")
	}
	var st Statement
	if err := json.Unmarshal(a, &st); err != nil {
		t.Fatal(err)
	}
	bd := st.Predicate.BuildDefinition
	if st.Type != StatementType || st.PredicateType != PredicateSLSA1 || st.Subject[0].Name != "compose/compose.yaml" ||
		bd.BuildType != BuildType || bd.ExternalParameters.Version != in.Version ||
		bd.ExternalParameters.Source.Digest["gitCommit"] != commit || bd.InternalParameters.SourceDateEpoch != in.Epoch ||
		!slices.Equal(bd.InternalParameters.Platforms, []string{"linux/amd64", "linux/arm64"}) ||
		len(bd.ResolvedDependencies) != 2 || bd.ResolvedDependencies[1].Digest["sha256"] != hexB ||
		st.Predicate.RunDetails.Builder.ID != in.Builder {
		t.Fatalf("statement %+v", st)
	}
}

func TestMakeProvenanceRefuses(t *testing.T) {
	for name, edit := range map[string]func(*ProvenanceInput){
		"no subjects":       func(in *ProvenanceInput) { in.Subjects = nil },
		"duplicate subject": func(in *ProvenanceInput) { in.Subjects = append(in.Subjects, in.Subjects[0]) },
		"bad digest":        func(in *ProvenanceInput) { in.Subjects[0].Digest = map[string]string{"sha256": "x"} },
		"two digests":       func(in *ProvenanceInput) { in.Subjects[0].Digest = map[string]string{"sha256": hexA, "sha512": "x"} },
		"bad version":       func(in *ProvenanceInput) { in.Version = "1.0" },
		"bad commit":        func(in *ProvenanceInput) { in.Source.Commit = "abc" },
		"bad builder":       func(in *ProvenanceInput) { in.Builder = "local builder" },
	} {
		in := testProvenanceInput()
		edit(&in)
		if _, err := MakeProvenance(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
