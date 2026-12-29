package release

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const npmListing = `[
  {"name": "@kelso/admin", "version": "0.0.0", "path": "/somewhere/web/apps/admin", "private": true,
   "dependencies": {
     "@kelso/ui": {"from": "@kelso/ui", "version": "link:../../packages/ui", "path": "/x",
       "dependencies": {"clsx": {"from": "clsx", "version": "2.1.1", "resolved": "https://registry.npmjs.org/clsx/-/clsx-2.1.1.tgz", "path": "/a"}}},
     "react-dom": {"from": "react-dom", "version": "19.3.1", "path": "/b",
       "dependencies": {"react": {"from": "react", "version": "19.3.1", "path": "/c"}, "scheduler": {"from": "scheduler", "version": "0.28.0"}}},
     "react": {"from": "react", "version": "19.3.1", "path": "/d"},
     "@radix-ui/react-slot": {"from": "@radix-ui/react-slot", "version": "1.5.1"}
   }}
]`

func TestNPMComponents(t *testing.T) {
	cs, err := NPMComponents([]byte(npmListing))
	if err != nil {
		t.Fatal(err)
	}
	var purls []string
	for _, c := range cs {
		purls = append(purls, c.PURL)
	}
	slices.Sort(purls)
	want := []string{"pkg:npm/%40radix-ui/react-slot@1.5.1", "pkg:npm/clsx@2.1.1", "pkg:npm/react-dom@19.3.1",
		"pkg:npm/react@19.3.1", "pkg:npm/scheduler@0.28.0"}
	if !slices.Equal(purls, want) {
		t.Fatalf("purls %q, want %q", purls, want)
	}
	// Paths in the listing don't matter.
	other := strings.ReplaceAll(npmListing, `"/`, `"/elsewhere/`)
	cs2, err := NPMComponents([]byte(other))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(purlsOf(dedupe(cs)), purlsOf(dedupe(cs2))) {
		t.Fatal("paths change the components")
	}
	for _, bad := range []string{`{}`, `[{"name":"a","dependencies":{"b":{"version":"1 2"}}}]`, `[{"name":"a","dependencies":{"b c":{"version":"1"}}}]`} {
		if _, err := NPMComponents([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func purlsOf(cs []Component) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.PURL)
	}
	return out
}

func FuzzNPMComponents(f *testing.F) {
	f.Add([]byte(npmListing))
	f.Fuzz(func(t *testing.T, data []byte) {
		cs, err := NPMComponents(data)
		if err != nil {
			return
		}
		for _, c := range cs {
			if !strings.HasPrefix(c.PURL, "pkg:npm/") || strings.ContainsAny(c.PURL, " \"\\") {
				t.Fatalf("purl %q", c.PURL)
			}
		}
	})
}

func TestGoComponents(t *testing.T) {
	bin := filepath.Join(helloBinaries(t), "linux_amd64", "kelso-gateway")
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	main, deps, err := GoComponents(data, "v0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if main.Name != "example.test/hello" || main.Version != "v0.2.0" || main.PURL != "pkg:golang/example.test/hello@v0.2.0" {
		t.Fatalf("main %+v", main)
	}
	if len(deps) == 0 || deps[0].Name != "stdlib" || !strings.HasPrefix(deps[0].PURL, "pkg:golang/stdlib@1.") {
		t.Fatalf("deps %+v", deps)
	}
	if _, _, err := GoComponents([]byte("not a binary"), "v1.0.0"); err == nil {
		t.Fatal("accepted a non-binary")
	}
}

func TestPURLEscaping(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"github.com/a/b", "v1.2.3+incompatible"}: "pkg:golang/github.com/a/b@v1.2.3%2Bincompatible",
		{"gopkg.in/yaml.v3", "v3.0.1"}:            "pkg:golang/gopkg.in/yaml.v3@v3.0.1",
	} {
		if got := GoPURL(in[0], in[1]); got != want {
			t.Errorf("GoPURL(%q) = %q, want %q", in, got, want)
		}
	}
	if got := OCIPURL("gcr.io/distroless/static", "sha256:"+hexA); got != "pkg:oci/static@sha256%3A"+hexA+"?repository_url=gcr.io/distroless/static" {
		t.Errorf("OCIPURL = %q", got)
	}
}

func testSBOMInput() SBOMInput {
	return SBOMInput{
		Subject: Subject{Name: "linux_amd64/kelso-gateway", Type: "application", Version: "v0.2.0", SHA256: hexA},
		Components: []Component{
			{Type: "library", Name: "react", Version: "19.3.1", PURL: "pkg:npm/react@19.3.1"},
			{Type: "library", Name: "stdlib", Version: "go1.27.4", PURL: "pkg:golang/stdlib@1.27.4"},
			{Type: "library", Name: "react", Version: "19.3.1", PURL: "pkg:npm/react@19.3.1"}, // duplicate
			{Type: "application", Name: "viakelso.com/kelso/gateway", Version: "v0.2.0", PURL: "pkg:golang/viakelso.com/kelso/gateway@v0.2.0", SHA256: hexB},
		},
		Epoch: time.Unix(1765000000, 0), Namespace: SBOMNamespace, Tool: ToolName,
	}
}

func TestSPDX(t *testing.T) {
	in := testSBOMInput()
	a, err := SPDX(in)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(in.Components)
	b, err := SPDX(in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("SPDX depends on component order")
	}
	var doc struct {
		SPDXVersion, DataLicense, SPDXID, DocumentNamespace string
		CreationInfo                                        struct{ Created string }
		Packages                                            []struct {
			SPDXID       string
			Name         string
			ExternalRefs []struct{ ReferenceLocator string }
			Checksums    []struct{ ChecksumValue string }
		}
		Relationships []struct{ SpdxElementID, RelationshipType, RelatedSpdxElement string }
	}
	if err := json.Unmarshal(a, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SPDXVersion != "SPDX-2.3" || doc.DataLicense != "CC0-1.0" || doc.SPDXID != "SPDXRef-DOCUMENT" ||
		doc.CreationInfo.Created != "2025-12-06T05:46:40Z" || !strings.HasPrefix(doc.DocumentNamespace, SBOMNamespace+"/v0.2.0/") {
		t.Fatalf("doc %+v", doc)
	}
	if len(doc.Packages) != 4 || doc.Packages[0].Checksums[0].ChecksumValue != hexA || len(doc.Relationships) != 4 {
		t.Fatalf("packages %+v relationships %+v", doc.Packages, doc.Relationships)
	}
	for _, p := range doc.Packages {
		if !strings.HasPrefix(p.SPDXID, "SPDXRef-") || strings.ContainsAny(p.SPDXID[8:], "_/ ") {
			t.Fatalf("SPDXID %q", p.SPDXID)
		}
	}
}

func TestCycloneDX(t *testing.T) {
	in := testSBOMInput()
	a, err := CycloneDX(in)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(in.Components)
	b, err := CycloneDX(in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("CycloneDX depends on component order")
	}
	var doc struct {
		BOMFormat, SpecVersion, SerialNumber string
		Metadata                             struct {
			Timestamp string
			Component struct{ Name, Type string }
		}
		Components []struct {
			BOMRef string `json:"bom-ref"`
		}
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
	}
	if err := json.Unmarshal(a, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || len(doc.SerialNumber) != len("urn:uuid:")+36 ||
		doc.SerialNumber[len("urn:uuid:")+14] != '8' || doc.Metadata.Component.Name != in.Subject.Name ||
		len(doc.Components) != 3 || len(doc.Dependencies) != 1 || len(doc.Dependencies[0].DependsOn) != 3 {
		t.Fatalf("doc %+v", doc)
	}
	// Another subject gets another serial number.
	in.Subject.SHA256 = hexB
	c, err := CycloneDX(in)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(c, []byte(doc.SerialNumber)) {
		t.Fatal("serial number doesn't follow the subject")
	}
}

func TestSBOMRefuses(t *testing.T) {
	for name, edit := range map[string]func(*SBOMInput){
		"no subject sha":   func(in *SBOMInput) { in.Subject.SHA256 = "" },
		"bad subject type": func(in *SBOMInput) { in.Subject.Type = "thing" },
		"no purl":          func(in *SBOMInput) { in.Components[0].PURL = "" },
		"bad hash":         func(in *SBOMInput) { in.Components[3].SHA256 = "xyz" },
	} {
		in := testSBOMInput()
		edit(&in)
		if _, err := SPDX(in); err == nil {
			t.Errorf("%s: SPDX accepted", name)
		}
		if _, err := CycloneDX(in); err == nil {
			t.Errorf("%s: CycloneDX accepted", name)
		}
	}
}

func TestBasePackages(t *testing.T) {
	base, _, _ := fakeBase(t)
	for _, plat := range []string{"linux/amd64", "linux/arm64"} {
		cs, err := BasePackages(base, plat)
		if err != nil {
			t.Fatal(err)
		}
		arch := strings.TrimPrefix(plat, "linux/")
		want := []string{
			"pkg:deb/debian/base-files@12.4%2Bdeb12u11?arch=" + arch + "&distro=debian-12",
			"pkg:deb/debian/tzdata@2025b-0%2Bdeb12u2?arch=all&distro=debian-12",
		}
		if got := purlsOf(cs); !slices.Equal(got, want) {
			t.Fatalf("%s: %q, want %q", plat, got, want)
		}
	}
	if _, err := BasePackages(base, "linux/s390x"); err == nil {
		t.Fatal("accepted a platform the base doesn't have")
	}
}

func TestParseControl(t *testing.T) {
	paras := parseControl([]byte("Package: a\nVersion: 1\nStatus: install ok installed\n\nPackage: b\nVersion: 2\nDescription: x\n more\n"))
	if len(paras) != 2 || paras[0]["Package"] != "a" || paras[1]["Description"] != "x\nmore" {
		t.Fatalf("%v", paras)
	}
}

func FuzzPackageFiles(f *testing.F) {
	layer, err := TarGz([]Entry{{Name: "var/lib/dpkg/status.d/x", Mode: 0o644, Data: []byte("Package: x\nVersion: 1\n")}}, time.Unix(0, 0))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(layer)
	f.Fuzz(func(t *testing.T, data []byte) {
		files, err := packageFiles(data)
		if err != nil {
			return
		}
		for _, d := range files {
			_ = parseControl(d)
		}
	})
}
