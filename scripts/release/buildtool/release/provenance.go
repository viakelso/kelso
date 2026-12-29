package release

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// In-toto and SLSA identifiers.
const (
	StatementType  = "https://in-toto.io/Statement/v1"
	PredicateSLSA1 = "https://slsa.dev/provenance/v1"
	// BuildType names kelso's release build (scripts/release/build.sh): its external parameters are the version and
	// the source, its internal parameters the pinned toolchain, the platforms and SOURCE_DATE_EPOCH.
	BuildType = "https://viakelso.com/kelso/release-build/v1"
)

// ResourceDescriptor is an SLSA resource descriptor.
type ResourceDescriptor struct {
	Name   string            `json:"name,omitempty"`
	URI    string            `json:"uri,omitempty"`
	Digest map[string]string `json:"digest"`
}

// Statement is an in-toto v1 statement with an SLSA v1 provenance predicate.
type Statement struct {
	Type          string               `json:"_type"`
	Subject       []ResourceDescriptor `json:"subject"`
	PredicateType string               `json:"predicateType"`
	Predicate     Provenance           `json:"predicate"`
}

// Provenance is the SLSA v1 provenance predicate.
type Provenance struct {
	BuildDefinition struct {
		BuildType            string               `json:"buildType"`
		ExternalParameters   ExternalParameters   `json:"externalParameters"`
		InternalParameters   InternalParameters   `json:"internalParameters"`
		ResolvedDependencies []ResourceDescriptor `json:"resolvedDependencies"`
	} `json:"buildDefinition"`
	RunDetails struct {
		Builder struct {
			ID string `json:"id"`
		} `json:"builder"`
	} `json:"runDetails"`
}

// ExternalParameters are what the release's caller chose.
type ExternalParameters struct {
	Version string `json:"version"`
	Source  struct {
		URI    string            `json:"uri"`
		Digest map[string]string `json:"digest"`
	} `json:"source"`
}

// InternalParameters are fixed by the source tree (the pins) and recorded for rebuilders.
type InternalParameters struct {
	SourceDateEpoch int64             `json:"sourceDateEpoch"`
	Platforms       []string          `json:"platforms"`
	Toolchain       map[string]string `json:"toolchain"`
}

// ProvenanceInput is what the statement records. The statement has no build time, run id or host detail, so two
// builds of the same source with the same builder id give the same bytes.
type ProvenanceInput struct {
	Version   string
	Source    Source
	Epoch     int64
	Builder   string
	Platforms []string
	Toolchain map[string]string
	Base      BaseRef
	Subjects  []ResourceDescriptor
}

// MakeProvenance writes the provenance statement as indented JSON, subjects sorted by name.
func MakeProvenance(in ProvenanceInput) ([]byte, error) {
	if !ValidVersion(in.Version) || !reCommit.MatchString(in.Source.Commit) || !reURI.MatchString(in.Source.URI) ||
		!reURI.MatchString(in.Builder) {
		return nil, errors.New("provenance: invalid version, source or builder")
	}
	if len(in.Subjects) == 0 {
		return nil, errors.New("provenance: no subjects")
	}
	subjects := slices.Clone(in.Subjects)
	slices.SortFunc(subjects, func(a, b ResourceDescriptor) int { return strings.Compare(a.Name, b.Name) })
	for i, s := range subjects {
		if !reHex.MatchString(s.Digest["sha256"]) || len(s.Digest) != 1 {
			return nil, fmt.Errorf("provenance: subject %q needs exactly a sha256 digest", s.Name)
		}
		if i > 0 && subjects[i-1].Name == s.Name {
			return nil, fmt.Errorf("provenance: subject %q given twice", s.Name)
		}
	}
	st := Statement{Type: StatementType, Subject: subjects, PredicateType: PredicateSLSA1}
	bd := &st.Predicate.BuildDefinition
	bd.BuildType = BuildType
	bd.ExternalParameters.Version = in.Version
	bd.ExternalParameters.Source.URI = in.Source.URI
	bd.ExternalParameters.Source.Digest = map[string]string{"gitCommit": in.Source.Commit}
	bd.InternalParameters = InternalParameters{SourceDateEpoch: in.Epoch, Platforms: slices.Sorted(slices.Values(in.Platforms)),
		Toolchain: in.Toolchain}
	bd.ResolvedDependencies = []ResourceDescriptor{
		{URI: in.Source.URI + "@" + in.Version, Digest: map[string]string{"gitCommit": in.Source.Commit}},
		{URI: "oci://" + in.Base.Registry + "/" + in.Base.Repository, Digest: map[string]string{"sha256": strings.TrimPrefix(in.Base.Digest, "sha256:")}},
	}
	st.Predicate.RunDetails.Builder.ID = in.Builder
	return indentJSON(st)
}
