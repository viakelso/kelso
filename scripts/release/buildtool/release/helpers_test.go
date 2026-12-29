package release

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// fakeBaseBlobs builds a small two-platform base image (a Docker manifest list, as distroless publishes, so the
// conversion to OCI types is exercised) and returns its blobs and index digest.
func fakeBaseBlobs(t testing.TB) (Blobs, string) {
	t.Helper()
	blobs := Blobs{}
	var manifests []Descriptor
	for _, arch := range []string{"amd64", "arm64"} {
		layer, err := TarGz([]Entry{
			{Name: "etc/passwd", Mode: 0o644, Data: []byte("nonroot:x:65532:65532::/home/nonroot:/sbin/nologin\n")},
			{Name: "etc/os-release", Mode: 0o644, Data: []byte("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n")},
			{Name: "var/lib/dpkg/status.d/tzdata", Mode: 0o644, Data: []byte("Package: tzdata\nVersion: 2025b-0+deb12u2\nArchitecture: all\nDescription: time zone\n and daylight-saving time data\n")},
			{Name: "var/lib/dpkg/status.d/tzdata.md5sums", Mode: 0o644, Data: []byte("abc  usr/share/zoneinfo/UTC\n")},
			{Name: "var/lib/dpkg/status.d/base-files", Mode: 0o644, Data: []byte("Package: base-files\nVersion: 12.4+deb12u11\nArchitecture: " + arch + "\n")},
		}, time.Unix(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		diff, err := gunzipForTest(layer)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := json.Marshal(map[string]any{
			"architecture": arch, "os": "linux", "created": "1970-01-01T00:00:00Z",
			"config":  map[string]any{"User": "65532", "Env": []string{"PATH=/usr/local/bin:/usr/bin"}, "Labels": map[string]string{"base": "yes"}, "Cmd": []string{"/bin/sh"}},
			"rootfs":  map[string]any{"type": "layers", "diff_ids": []string{DigestOf(diff)}},
			"history": []map[string]string{{"created": "1970-01-01T00:00:00Z", "created_by": "base"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		m := ImageManifest{SchemaVersion: 2, MediaType: MediaDockerManifest,
			Config: blobs.Put(MediaDockerConfig, cfg), Layers: []Descriptor{blobs.Put(MediaDockerLayerGz, layer)}}
		mb, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		d := blobs.Put(MediaDockerManifest, mb)
		d.Platform = &Platform{OS: "linux", Architecture: arch}
		if arch == "arm64" {
			d.Platform.Variant = "v8"
		}
		manifests = append(manifests, d)
	}
	ib, err := json.Marshal(Index{SchemaVersion: 2, MediaType: MediaDockerList, Manifests: manifests})
	if err != nil {
		t.Fatal(err)
	}
	return blobs, blobs.Put(MediaDockerList, ib).Digest
}

// fakeBase writes the fake base into a cache and loads it back.
func fakeBase(t testing.TB) (*BaseImage, BaseRef, Cache) {
	t.Helper()
	blobs, digest := fakeBaseBlobs(t)
	c := Cache{Dir: t.TempDir()}
	for d, data := range blobs {
		if err := c.Put(d, data); err != nil {
			t.Fatal(err)
		}
	}
	ref, err := ParseBaseRef("registry.test/distroless/static:nonroot@" + digest)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadBase(c, ref, []string{"linux/amd64", "linux/arm64"})
	if err != nil {
		t.Fatal(err)
	}
	return b, ref, c
}

var (
	helloOnce sync.Once
	helloDir  string
	helloErr  error
)

// helloBinaries builds a tiny Go program per platform (once per test binary), so that the SBOM step has real build
// information to read. It returns a directory laid out as build.sh lays out its binaries.
func helloBinaries(t testing.TB) string {
	t.Helper()
	helloOnce.Do(func() {
		dir, err := os.MkdirTemp("", "kelso-buildtool-hello-")
		if err != nil {
			helloErr = err
			return
		}
		helloDir = dir
		src := filepath.Join(dir, "src")
		if err := os.MkdirAll(src, 0o750); err != nil {
			helloErr = err
			return
		}
		files := map[string]string{
			"go.mod":  "module example.test/hello\n\ngo 1.22\n",
			"main.go": "package main\n\nvar version = \"dev\"\n\nfunc main() { println(version) }\n",
		}
		for n, c := range files {
			if err := os.WriteFile(filepath.Join(src, n), []byte(c), 0o600); err != nil {
				helloErr = err
				return
			}
		}
		for _, p := range []struct{ os, arch, name string }{
			{"linux", "amd64", "kelso-gateway"}, {"linux", "arm64", "kelso-gateway"},
			{"linux", "amd64", "kelso"}, {"windows", "amd64", "kelso.exe"},
		} {
			out := filepath.Join(dir, "bin", p.os+"_"+p.arch, p.name)
			cmd := exec.Command("go", "build", //nolint:gosec // G204: fixed arguments, the test's own go
				"-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid= -X main.version="+p.name, "-o", out, ".")
			cmd.Dir = src
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+p.os, "GOARCH="+p.arch, "GOWORK=off", "GOFLAGS=", "GOTOOLCHAIN=local")
			if b, err := cmd.CombinedOutput(); err != nil {
				helloErr = &buildErr{string(b), err}
				return
			}
		}
	})
	if helloErr != nil {
		t.Fatalf("building the test binaries: %v", helloErr)
	}
	return filepath.Join(helloDir, "bin")
}

type buildErr struct {
	out string
	err error
}

func (e *buildErr) Error() string { return e.err.Error() + ": " + e.out }

// cleanupDirs are shared temporary directories, removed after every test ran.
var cleanupDirs []string

func TestMain(m *testing.M) {
	code := m.Run()
	if helloDir != "" {
		os.RemoveAll(helloDir)
	}
	for _, d := range cleanupDirs {
		os.RemoveAll(d)
	}
	os.Exit(code)
}
