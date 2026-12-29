package releaseverify

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
)

// The signature files next to the manifest.
const (
	BundleName       = ManifestName + ".sigstore.json"
	SSHSignatureName = ManifestName + ".sig"
	AttestationName  = "kelso-release.provenance.sigstore.json"
)

// Defaults of the release identity: the repository the release workflows run in and their OIDC issuer.
const (
	DefaultRepository      = "https://github.com/viakelso/kelso"
	DefaultIssuer          = "https://token.actions.githubusercontent.com"
	DefaultReleaseWorkflow = ".github/workflows/release.yml"
	DefaultBuildWorkflow   = ".github/workflows/release-build.yml"
	// GitHubBuildType is the build type of GitHub's build provenance attestations.
	GitHubBuildType = "https://actions.github.io/buildtypes/workflow/v1"
)

// In-toto and SLSA identifiers.
const (
	StatementType  = "https://in-toto.io/Statement/v1"
	PredicateSLSA1 = "https://slsa.dev/provenance/v1"
)

// Policy is what a release must satisfy.
type Policy struct {
	Root    *TrustedRoot
	Signers []AllowedSigner
	// SignerPin, when set, is the one maintainer key fingerprint (SHA256:…) accepted.
	SignerPin string
	// Repository, Issuer and the workflow paths make the expected identities: the manifest bundle is signed by
	// Repository/ReleaseWorkflow@refs/tags/<version>, the provenance by Repository/BuildWorkflow@refs/tags/<version>,
	// both from the manifest's commit.
	Repository, Issuer, ReleaseWorkflow, BuildWorkflow string
}

// DefaultPolicy is the policy of kelso's own releases, without its trust anchors.
func DefaultPolicy() Policy {
	return Policy{Repository: DefaultRepository, Issuer: DefaultIssuer, ReleaseWorkflow: DefaultReleaseWorkflow,
		BuildWorkflow: DefaultBuildWorkflow}
}

// identity is the expected signer of workflow for a release.
func (p Policy) identity(workflow, version, commit string) Identity {
	return Identity{SAN: p.Repository + "/" + workflow + "@refs/tags/" + version, Issuer: p.Issuer,
		SourceRepository: p.Repository, SourceCommit: commit, SourceRef: "refs/tags/" + version}
}

// ManifestIdentity is the expected signer of the manifest's Sigstore bundle.
func (p Policy) ManifestIdentity(m *Manifest) Identity {
	return p.identity(p.ReleaseWorkflow, m.Version, m.Commit)
}

// Signatures are what the two signatures over a manifest proved.
type Signatures struct {
	Manifest *Manifest
	// SignedAt is the Sigstore bundle's verified RFC 3161 time, at which the SSH key's window was checked.
	SignedAt     time.Time
	Identity     string
	LogIndex     int64
	SSHPrincipal string
	SSHKey       string
}

// VerifyBundle checks the manifest's Sigstore bundle alone (kelso-verify for the installer, which checks the SSH
// signature itself with ssh-keygen at the time this returns). The bundle needs an RFC 3161 timestamp.
func VerifyBundle(manifest, bundle []byte, p Policy) (*Manifest, *Verified, error) {
	m, err := ParseManifest(manifest)
	if err != nil {
		return nil, nil, err
	}
	v, err := VerifyBlob(bundle, manifest, p.Root, p.ManifestIdentity(m), BundleOptions{RequireRFC3161: true})
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", BundleName, err)
	}
	return m, v, nil
}

// VerifySignatures checks both signatures over the manifest (ADR-0029): the Sigstore bundle from the release
// workflow, then the SSH signature by a maintainer key whose window covers the bundle's verified time.
func VerifySignatures(manifest, bundle, sshSig []byte, p Policy) (*Signatures, error) {
	m, v, err := VerifyBundle(manifest, bundle, p)
	if err != nil {
		return nil, err
	}
	sv, err := VerifySSH(sshSig, manifest, p.Signers, SSHNamespace, v.Time, p.SignerPin)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", SSHSignatureName, err)
	}
	return &Signatures{Manifest: m, SignedAt: v.Time, Identity: p.ManifestIdentity(m).SAN, LogIndex: v.LogIndex,
		SSHPrincipal: sv.Principal, SSHKey: sv.Fingerprint}, nil
}

// Report is what VerifyRelease found.
type Report struct {
	Signatures *Signatures
	// ProvenanceIdentity is the signer of the build provenance attestation.
	ProvenanceIdentity string
	// Checked counts the artefacts whose digests were checked.
	Checked int
	// Problems lists every artefact, SBOM or provenance problem. Empty means the release verified.
	Problems []string
}

// VerifyRelease checks a release tree: both signatures over the manifest (a failure there stops it), then that the
// manifest has no line of a kind it doesn't know, every artefact's digest, the OCI layouts, the SBOMs (one SPDX and
// one CycloneDX per binary, archive and image), the build's provenance statement and the signed provenance attestation,
// whose subjects must both be exactly the manifest's artefacts.
func VerifyRelease(dir string, p Policy) (*Report, error) {
	read := func(name string, limit int64) ([]byte, error) {
		b, err := readLimited(dir, name, limit)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return b, nil
	}
	manifest, err := read(ManifestName, MaxManifestSize)
	if err != nil {
		return nil, err
	}
	bundle, err := read(BundleName, MaxBundleSize)
	if err != nil {
		return nil, err
	}
	sshSig, err := read(SSHSignatureName, MaxSSHSignatureSize)
	if err != nil {
		return nil, err
	}
	sigs, err := VerifySignatures(manifest, bundle, sshSig, p)
	if err != nil {
		return nil, err
	}
	m := sigs.Manifest
	r := &Report{Signatures: sigs}
	problem := func(format string, a ...any) { r.Problems = append(r.Problems, fmt.Sprintf(format, a...)) }

	// A line of a kind this verifier doesn't know is one it can't check: the release doesn't verify (fail closed).
	// Parsing keeps such lines, as the format asks; a verifier that vouches for every line can't.
	for _, l := range m.Unknown {
		kind, _, _ := strings.Cut(l, " ")
		problem("manifest: a %q line, a kind this verifier can't check: %s", kind, l)
	}

	// Every listed file's digest.
	check := func(a Artefact) {
		r.Checked++
		got, err := fileSHA256(dir, a.Path)
		switch {
		case err != nil:
			problem("%s: %v", a.Path, err)
		case got != a.SHA256:
			problem("%s: sha256 %s, the manifest says %s", a.Path, got, a.SHA256)
		}
	}
	for _, list := range [][]Artefact{m.Files, m.Archives, m.OCI, m.Provenance} {
		for _, a := range list {
			check(a)
		}
	}
	for _, s := range m.SBOMs {
		check(Artefact{SHA256: s.SHA256, Path: s.Path})
	}
	images := map[string]ImageRef{}
	for _, i := range m.Images {
		images[i.Name] = i
	}
	for _, o := range m.OCI {
		img, ok := images[o.Name]
		if !ok {
			problem("%s: no image line for %s", o.Path, o.Name)
			continue
		}
		if err := checkLayout(dir, o.Path, img.Digest); err != nil {
			problem("%s: %v", o.Path, err)
		}
	}
	for _, i := range m.Images {
		if !slices.ContainsFunc(m.OCI, func(o Artefact) bool { return o.Name == i.Name }) {
			problem("image %s: no OCI layout in the release", i.Name)
		}
	}
	r.Problems = append(r.Problems, checkSBOMs(dir, m)...)

	// Provenance: the build's statement and the signed attestation agree with the manifest.
	subjects := Subjects(m)
	if len(m.Provenance) != 1 {
		problem("the manifest lists %d provenance statements, want one", len(m.Provenance))
	} else if st, err := read(m.Provenance[0].Path, MaxManifestSize*4); err != nil {
		problem("%v", err)
	} else {
		for _, e := range checkBuildStatement(st, m, subjects) {
			problem("%s: %s", m.Provenance[0].Path, e)
		}
	}
	att, err := read(AttestationName, MaxBundleSize)
	if err != nil {
		problem("%v", err)
	} else {
		id := p.identity(p.BuildWorkflow, m.Version, m.Commit)
		typ, payload, _, err := VerifyDSSE(att, p.Root, id, BundleOptions{})
		switch {
		case err != nil:
			problem("%s: %v", AttestationName, err)
		case typ != InTotoPayloadType:
			problem("%s: payload type %q", AttestationName, typ)
		default:
			r.ProvenanceIdentity = id.SAN
			for _, e := range checkAttestation(payload, m, subjects, p) {
				problem("%s: %s", AttestationName, e)
			}
		}
	}
	return r, nil
}

// Subjects are what the provenance must name: every file, archive, OCI layout and SBOM by path, and every image by
// repository, each with its sha256 (the buildtool's pack command).
func Subjects(m *Manifest) map[string]string {
	s := map[string]string{}
	for _, list := range [][]Artefact{m.Files, m.Archives, m.OCI} {
		for _, a := range list {
			s[a.Path] = a.SHA256
		}
	}
	for _, x := range m.SBOMs {
		s[x.Path] = x.SHA256
	}
	for _, i := range m.Images {
		s[i.Repository] = i.Digest
	}
	return s
}

type resourceDescriptor struct {
	Name   string            `json:"name"`
	URI    string            `json:"uri"`
	Digest map[string]string `json:"digest"`
}

type statement struct {
	Type          string               `json:"_type"`
	Subject       []resourceDescriptor `json:"subject"`
	PredicateType string               `json:"predicateType"`
	Predicate     struct {
		BuildDefinition struct {
			BuildType          string `json:"buildType"`
			ExternalParameters struct {
				// Written by the release build.
				Version string `json:"version"`
				Source  struct {
					URI    string            `json:"uri"`
					Digest map[string]string `json:"digest"`
				} `json:"source"`
				// GitHub's workflow build.
				Workflow struct {
					Ref        string `json:"ref"`
					Repository string `json:"repository"`
					Path       string `json:"path"`
				} `json:"workflow"`
			} `json:"externalParameters"`
			ResolvedDependencies []resourceDescriptor `json:"resolvedDependencies"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
		} `json:"runDetails"`
	} `json:"predicate"`
}

func parseStatement(data []byte) (*statement, []string) {
	var st statement
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, []string{"not an in-toto statement: " + err.Error()}
	}
	if st.Type != StatementType || st.PredicateType != PredicateSLSA1 {
		return nil, []string{fmt.Sprintf("statement %q with predicate %q, want an SLSA v1 provenance", st.Type, st.PredicateType)}
	}
	return &st, nil
}

// compareSubjects reports every subject missing, extra or with another digest.
func compareSubjects(got []resourceDescriptor, want map[string]string) []string {
	var problems []string
	seen := map[string]bool{}
	for _, s := range got {
		w, ok := want[s.Name]
		switch {
		case seen[s.Name]:
			problems = append(problems, fmt.Sprintf("subject %s named twice", s.Name))
		case !ok:
			problems = append(problems, fmt.Sprintf("subject %s is not in the manifest", s.Name))
		case len(s.Digest) != 1 || s.Digest["sha256"] != w:
			problems = append(problems, fmt.Sprintf("subject %s has digest %v, the manifest says sha256 %s", s.Name, s.Digest, w))
		}
		seen[s.Name] = true
	}
	for _, n := range slices.Sorted(maps.Keys(want)) {
		if !seen[n] {
			problems = append(problems, fmt.Sprintf("no subject for %s", n))
		}
	}
	return problems
}

func checkBuildStatement(data []byte, m *Manifest, subjects map[string]string) []string {
	st, problems := parseStatement(data)
	if st == nil {
		return problems
	}
	problems = compareSubjects(st.Subject, subjects)
	ep := st.Predicate.BuildDefinition.ExternalParameters
	if ep.Version != m.Version || ep.Source.URI != m.SourceURI || ep.Source.Digest["gitCommit"] != m.Commit {
		problems = append(problems, "the statement's version or source is not the manifest's")
	}
	if st.Predicate.RunDetails.Builder.ID != m.Builder {
		problems = append(problems, "the statement's builder is not the manifest's")
	}
	return problems
}

func checkAttestation(data []byte, m *Manifest, subjects map[string]string, p Policy) []string {
	st, problems := parseStatement(data)
	if st == nil {
		return problems
	}
	problems = compareSubjects(st.Subject, subjects)
	bd := st.Predicate.BuildDefinition
	if bd.BuildType != GitHubBuildType {
		problems = append(problems, fmt.Sprintf("build type %q, want %q", bd.BuildType, GitHubBuildType))
	}
	wf := bd.ExternalParameters.Workflow
	if wf.Ref != "refs/tags/"+m.Version || wf.Repository != p.Repository {
		problems = append(problems, fmt.Sprintf("built from %s at %s, want %s at refs/tags/%s", wf.Repository, wf.Ref, p.Repository, m.Version))
	}
	if !slices.ContainsFunc(bd.ResolvedDependencies, func(d resourceDescriptor) bool {
		return d.Digest["gitCommit"] == m.Commit && strings.HasPrefix(d.URI, "git+"+p.Repository+"@")
	}) {
		problems = append(problems, "the source it was built from is not the manifest's commit "+m.Commit)
	}
	return problems
}

// SBOM shapes, enough to tell the two formats apart.
type sbomDoc struct {
	SPDXVersion string `json:"spdxVersion"`
	BOMFormat   string `json:"bomFormat"`
}

func checkSBOMs(dir string, m *Manifest) []string {
	var problems []string
	want := map[string]bool{}
	for _, f := range m.Files {
		if f.OS != "any" {
			want[f.Path] = true
		}
	}
	for _, a := range m.Archives {
		want[a.Path] = true
	}
	for _, i := range m.Images {
		want["image:"+i.Name] = true
	}
	have := map[string]bool{}
	for _, s := range m.SBOMs {
		if !want[s.Subject] {
			problems = append(problems, fmt.Sprintf("%s: SBOM of %s, which the release doesn't have", s.Path, s.Subject))
			continue
		}
		have[s.Format+" "+s.Subject] = true
		data, err := readLimited(dir, s.Path, 64<<20)
		if err != nil {
			continue // reported by the digest check
		}
		var d sbomDoc
		ok := json.Unmarshal(data, &d) == nil && ((s.Format == "spdx" && strings.HasPrefix(d.SPDXVersion, "SPDX-")) ||
			(s.Format == "cyclonedx" && d.BOMFormat == "CycloneDX"))
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: not a %s SBOM", s.Path, s.Format))
		}
	}
	for _, subj := range slices.Sorted(maps.Keys(want)) {
		for _, f := range []string{"spdx", "cyclonedx"} {
			if !have[f+" "+subj] {
				problems = append(problems, fmt.Sprintf("no %s SBOM for %s", f, subj))
			}
		}
	}
	return problems
}

// Layout limits, as scripts/release/buildtool.
const (
	maxLayoutBlob  = 1 << 30
	maxLayoutTotal = 2 << 30
)

// checkLayout checks that an OCI image layout tar holds the image index the manifest names: a blob with that
// digest, which index.json lists.
func checkLayout(dir, rel, digest string) error {
	f, err := openIn(dir, rel)
	if err != nil {
		return err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	var total int64
	var indexJSON []byte
	found := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("layout: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		total += h.Size
		if h.Size < 0 || h.Size > maxLayoutBlob || total > maxLayoutTotal {
			return errors.New("layout: too large")
		}
		switch h.Name {
		case "index.json":
			if indexJSON != nil {
				return errors.New("layout: index.json given twice")
			}
			if indexJSON, err = io.ReadAll(io.LimitReader(tr, 1<<20)); err != nil {
				return fmt.Errorf("layout: %w", err)
			}
		case "blobs/sha256/" + digest:
			hh := sha256.New()
			if _, err := io.Copy(hh, io.LimitReader(tr, h.Size)); err != nil {
				return fmt.Errorf("layout: %w", err)
			}
			if hex.EncodeToString(hh.Sum(nil)) != digest || found {
				return errors.New("layout: the image index blob does not match its digest")
			}
			found = true
		}
	}
	var idx struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	if !found {
		return fmt.Errorf("layout: no image index sha256:%s", digest)
	}
	if json.Unmarshal(indexJSON, &idx) != nil ||
		!slices.ContainsFunc(idx.Manifests, func(d struct {
			Digest string `json:"digest"`
		}) bool {
			return d.Digest == "sha256:"+digest
		}) {
		return fmt.Errorf("layout: index.json does not list sha256:%s", digest)
	}
	return nil
}

// openIn opens a regular file at rel inside dir; nothing outside dir is reachable (os.Root), whatever links the
// tree holds.
func openIn(dir, rel string) (*os.File, error) {
	if !ValidPath(rel) {
		return nil, errors.New("invalid path")
	}
	f, err := os.OpenInRoot(dir, rel)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("not a regular file")
	}
	return f, nil
}

func fileSHA256(dir, rel string) (string, error) {
	f, err := openIn(dir, rel)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readLimited(dir, rel string, limit int64) ([]byte, error) {
	f, err := openIn(dir, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("too large")
	}
	return b, nil
}
