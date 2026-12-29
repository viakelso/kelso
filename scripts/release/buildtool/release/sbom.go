package release

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Component is one thing an artefact contains: a Go module, the Go standard library, an npm package, a binary or a
// base image.
type Component struct {
	Type    string // application, library or container
	Name    string
	Version string
	PURL    string
	SHA256  string // optional: the component's own digest (binaries, images)
}

// Subject is the artefact an SBOM describes.
type Subject struct {
	Name    string // the artefact's path in the release tree, or image:<name>
	Type    string // application, file or container
	Version string
	SHA256  string // the file's sha256, or the image index digest's hex
}

// SBOMInput is everything an SBOM says.
type SBOMInput struct {
	Subject    Subject
	Components []Component
	// Epoch is the document's creation time (SOURCE_DATE_EPOCH), so the document is reproducible.
	Epoch time.Time
	// Namespace is the base URI of SPDX document namespaces.
	Namespace string
	// Tool names the generator.
	Tool string
}

// GoComponents reads a Go binary's embedded build information and lists the standard library and every module
// linked in. A module of the workspace (version "(devel)") gets mainVersion.
func GoComponents(binary []byte, mainVersion string) (Component, []Component, error) {
	bi, err := buildinfo.Read(bytes.NewReader(binary))
	if err != nil {
		return Component{}, nil, fmt.Errorf("sbom: no Go build information: %w", err)
	}
	ver := func(v string) string {
		if v == "" || v == "(devel)" {
			return mainVersion
		}
		return v
	}
	main := Component{Type: "application", Name: bi.Main.Path, Version: ver(bi.Main.Version),
		PURL: GoPURL(bi.Main.Path, ver(bi.Main.Version))}
	gov := strings.TrimPrefix(bi.GoVersion, "go")
	out := []Component{{Type: "library", Name: "stdlib", Version: bi.GoVersion, PURL: GoPURL("stdlib", gov)}}
	for _, d := range bi.Deps {
		m := d
		if d.Replace != nil {
			m = d.Replace
		}
		v := ver(m.Version)
		out = append(out, Component{Type: "library", Name: m.Path, Version: v, PURL: GoPURL(m.Path, v)})
	}
	return main, out, nil
}

// NPMComponents reads `pnpm list --prod --depth Infinity --json` and lists every package from the registry once;
// workspace packages (link: versions) are kelso's own source and are skipped. Paths and URLs in the listing are
// ignored, so the result doesn't depend on where the tree was built.
func NPMComponents(listing []byte) ([]Component, error) {
	type node struct {
		From         string           `json:"from"`
		Name         string           `json:"name"`
		Version      string           `json:"version"`
		Dependencies map[string]*node `json:"dependencies"`
	}
	var roots []*node
	if err := json.Unmarshal(listing, &roots); err != nil {
		return nil, fmt.Errorf("sbom: npm listing: %w", err)
	}
	seen := map[string]Component{}
	var walk func(name string, n *node, depth int) error
	walk = func(name string, n *node, depth int) error {
		if n == nil {
			return nil
		}
		if depth > 256 {
			return errors.New("sbom: npm listing is nested too deep")
		}
		if n.From != "" {
			name = n.From
		}
		if !strings.HasPrefix(n.Version, "link:") && n.Version != "" && depth > 0 {
			if !validNPM(name, n.Version) {
				return fmt.Errorf("sbom: npm listing: invalid package %q@%q", name, n.Version)
			}
			p := NPMPURL(name, n.Version)
			seen[p] = Component{Type: "library", Name: name, Version: n.Version, PURL: p}
		}
		for _, k := range slices.Sorted(maps.Keys(n.Dependencies)) {
			if err := walk(k, n.Dependencies[k], depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	for _, r := range roots {
		if err := walk(r.Name, r, 0); err != nil {
			return nil, err
		}
	}
	return slices.Collect(maps.Values(seen)), nil
}

func validNPM(name, version string) bool {
	if name == "" || len(name) > 214 || version == "" || len(version) > 256 {
		return false
	}
	for _, s := range []string{name, version} {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' {
				return false
			}
		}
	}
	return true
}

// purlSegment percent-encodes everything but unreserved characters.
func purlSegment(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func purlPath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = purlSegment(s)
	}
	return strings.Join(segs, "/")
}

// GoPURL is pkg:golang/<module path>@<version>.
func GoPURL(path, version string) string {
	return "pkg:golang/" + purlPath(path) + "@" + purlSegment(version)
}

// NPMPURL is pkg:npm/[%40scope/]name@version.
func NPMPURL(name, version string) string {
	return "pkg:npm/" + purlPath(name) + "@" + purlSegment(version)
}

// OCIPURL is pkg:oci/<name>@sha256:<hex>?repository_url=<repository>.
func OCIPURL(repository, digest string) string {
	name := repository[strings.LastIndex(repository, "/")+1:]
	return "pkg:oci/" + purlSegment(name) + "@" + purlSegment(digest) + "?repository_url=" + purlPath(repository)
}

// dedupe sorts components by purl and drops repeats.
func dedupe(cs []Component) []Component {
	by := map[string]Component{}
	for _, c := range cs {
		by[c.PURL+"\x00"+c.SHA256] = c
	}
	out := slices.Collect(maps.Values(by))
	slices.SortFunc(out, func(a, b Component) int {
		if c := strings.Compare(a.PURL, b.PURL); c != 0 {
			return c
		}
		return strings.Compare(a.SHA256, b.SHA256)
	})
	return out
}

// SPDX writes an SPDX 2.3 JSON document: the subject as the described package, which CONTAINS every component.
func SPDX(in SBOMInput) ([]byte, error) {
	type checksum struct {
		Algorithm string `json:"algorithm"`
		Value     string `json:"checksumValue"`
	}
	type extRef struct {
		Category string `json:"referenceCategory"`
		Type     string `json:"referenceType"`
		Locator  string `json:"referenceLocator"`
	}
	type pkg struct {
		SPDXID           string     `json:"SPDXID"`
		Name             string     `json:"name"`
		VersionInfo      string     `json:"versionInfo,omitempty"`
		DownloadLocation string     `json:"downloadLocation"`
		FilesAnalyzed    bool       `json:"filesAnalyzed"`
		LicenseConcluded string     `json:"licenseConcluded"`
		LicenseDeclared  string     `json:"licenseDeclared"`
		CopyrightText    string     `json:"copyrightText"`
		Purpose          string     `json:"primaryPackagePurpose,omitempty"`
		Checksums        []checksum `json:"checksums,omitempty"`
		ExternalRefs     []extRef   `json:"externalRefs,omitempty"`
	}
	type rel struct {
		Element string `json:"spdxElementId"`
		Type    string `json:"relationshipType"`
		Related string `json:"relatedSpdxElement"`
	}
	type doc struct {
		SPDXVersion       string `json:"spdxVersion"`
		DataLicense       string `json:"dataLicense"`
		SPDXID            string `json:"SPDXID"`
		Name              string `json:"name"`
		DocumentNamespace string `json:"documentNamespace"`
		CreationInfo      struct {
			Created  string   `json:"created"`
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		Packages      []pkg `json:"packages"`
		Relationships []rel `json:"relationships"`
	}
	if err := in.validate(); err != nil {
		return nil, err
	}
	purpose := map[string]string{"application": "APPLICATION", "library": "LIBRARY", "container": "CONTAINER", "file": "ARCHIVE"}
	d := doc{SPDXVersion: "SPDX-2.3", DataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT", Name: in.Subject.Name}
	d.DocumentNamespace = fmt.Sprintf("%s/%s/%s-%s", strings.TrimSuffix(in.Namespace, "/"), purlSegment(in.Subject.Version),
		purlPath(strings.ReplaceAll(in.Subject.Name, ":", "/")), in.Subject.SHA256[:16])
	d.CreationInfo.Created = in.Epoch.UTC().Format(time.RFC3339)
	d.CreationInfo.Creators = []string{"Tool: " + in.Tool}
	root := pkg{SPDXID: "SPDXRef-Subject", Name: in.Subject.Name, VersionInfo: in.Subject.Version, DownloadLocation: "NOASSERTION",
		LicenseConcluded: "NOASSERTION", LicenseDeclared: "Apache-2.0", CopyrightText: "NOASSERTION",
		Purpose: purpose[in.Subject.Type], Checksums: []checksum{{"SHA256", in.Subject.SHA256}}}
	d.Packages = append(d.Packages, root)
	d.Relationships = append(d.Relationships, rel{"SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Subject"})
	for i, c := range dedupe(in.Components) {
		p := pkg{SPDXID: fmt.Sprintf("SPDXRef-Component-%d", i+1), Name: c.Name, VersionInfo: c.Version,
			DownloadLocation: "NOASSERTION", LicenseConcluded: "NOASSERTION", LicenseDeclared: "NOASSERTION",
			CopyrightText: "NOASSERTION", Purpose: purpose[c.Type],
			ExternalRefs: []extRef{{"PACKAGE-MANAGER", "purl", c.PURL}}}
		if c.SHA256 != "" {
			p.Checksums = []checksum{{"SHA256", c.SHA256}}
		}
		d.Packages = append(d.Packages, p)
		d.Relationships = append(d.Relationships, rel{"SPDXRef-Subject", "CONTAINS", p.SPDXID})
	}
	return indentJSON(d)
}

// CycloneDX writes a CycloneDX 1.6 JSON document: the subject as metadata.component, every component, and the
// subject depending on all of them. The serial number is derived from the subject, so it is reproducible.
func CycloneDX(in SBOMInput) ([]byte, error) {
	type hash struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	}
	type comp struct {
		Type    string `json:"type"`
		BOMRef  string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
		PURL    string `json:"purl,omitempty"`
		Hashes  []hash `json:"hashes,omitempty"`
	}
	type dep struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	}
	type tool struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	type doc struct {
		BOMFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Version      int    `json:"version"`
		Metadata     struct {
			Timestamp string `json:"timestamp"`
			Tools     struct {
				Components []tool `json:"components"`
			} `json:"tools"`
			Component comp `json:"component"`
		} `json:"metadata"`
		Components   []comp `json:"components"`
		Dependencies []dep  `json:"dependencies"`
	}
	if err := in.validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte("kelso-sbom\x00" + in.Subject.Name + "\x00" + in.Subject.SHA256))
	sum[6] = sum[6]&0x0f | 0x80 // version 8: custom (RFC 9562)
	sum[8] = sum[8]&0x3f | 0x80 // variant
	h := hex.EncodeToString(sum[:16])
	d := doc{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		SerialNumber: fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s", h[:8], h[8:12], h[12:16], h[16:20], h[20:32])}
	d.Metadata.Timestamp = in.Epoch.UTC().Format(time.RFC3339)
	d.Metadata.Tools.Components = []tool{{Type: "application", Name: in.Tool}}
	d.Metadata.Component = comp{Type: in.Subject.Type, BOMRef: "subject", Name: in.Subject.Name, Version: in.Subject.Version,
		Hashes: []hash{{"SHA-256", in.Subject.SHA256}}}
	root := dep{Ref: "subject", DependsOn: []string{}}
	d.Components = []comp{}
	for _, c := range dedupe(in.Components) {
		ref := c.PURL
		if c.SHA256 != "" {
			ref += "#sha256:" + c.SHA256
		}
		x := comp{Type: c.Type, BOMRef: ref, Name: c.Name, Version: c.Version, PURL: c.PURL}
		if c.SHA256 != "" {
			x.Hashes = []hash{{"SHA-256", c.SHA256}}
		}
		d.Components = append(d.Components, x)
		root.DependsOn = append(root.DependsOn, ref)
	}
	d.Dependencies = []dep{root}
	return indentJSON(d)
}

func (in SBOMInput) validate() error {
	if in.Subject.Name == "" || !reHex.MatchString(in.Subject.SHA256) {
		return errors.New("sbom: the subject needs a name and a sha256")
	}
	switch in.Subject.Type {
	case "application", "file", "container":
	default:
		return fmt.Errorf("sbom: unknown subject type %q", in.Subject.Type)
	}
	for _, c := range in.Components {
		if c.PURL == "" || c.Name == "" {
			return fmt.Errorf("sbom: component %q has no purl", c.Name)
		}
		if c.SHA256 != "" && !reHex.MatchString(c.SHA256) {
			return fmt.Errorf("sbom: component %q has an invalid sha256", c.Name)
		}
	}
	return nil
}

func indentJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
