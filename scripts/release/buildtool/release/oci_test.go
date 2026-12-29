package release

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func testImageSpec() ImageSpec {
	return ImageSpec{
		Binaries:  map[string][]byte{"linux/amd64": []byte("amd64 binary"), "linux/arm64": []byte("arm64 binary")},
		Path:      "/usr/local/bin/kelso",
		User:      "65532:65532",
		Epoch:     time.Unix(1765000000, 0),
		Labels:    map[string]string{"org.opencontainers.image.version": "v0.2.0"},
		CreatedBy: "test",
	}
}

func TestBuildImage(t *testing.T) {
	base, _, _ := fakeBase(t)
	img, err := BuildImage(base, testImageSpec())
	if err != nil {
		t.Fatal(err)
	}
	again, err := BuildImage(base, testImageSpec())
	if err != nil {
		t.Fatal(err)
	}
	if img.Index.Digest != again.Index.Digest {
		t.Fatal("image index digest differs between two builds")
	}
	var idx Index
	if err := strictJSON(img.Blobs[img.Index.Digest], &idx); err != nil {
		t.Fatal(err)
	}
	if idx.MediaType != MediaOCIIndex || len(idx.Manifests) != 2 {
		t.Fatalf("index %+v", idx)
	}
	for _, md := range idx.Manifests {
		var m ImageManifest
		if err := strictJSON(img.Blobs[md.Digest], &m); err != nil {
			t.Fatal(err)
		}
		if m.MediaType != MediaOCIManifest || m.Config.MediaType != MediaOCIConfig || len(m.Layers) != 2 {
			t.Fatalf("manifest %+v", m)
		}
		for _, l := range m.Layers {
			if l.MediaType != MediaOCILayerGz {
				t.Fatalf("layer media type %q not converted", l.MediaType)
			}
		}
		if m.Annotations["org.opencontainers.image.base.name"] != base.Ref {
			t.Fatalf("annotations %v", m.Annotations)
		}
		var cfg struct {
			Created string `json:"created"`
			Config  struct {
				User       string
				Entrypoint []string
				Cmd        []string
				Env        []string
				Labels     map[string]string
			} `json:"config"`
			RootFS struct {
				DiffIDs []string `json:"diff_ids"`
			} `json:"rootfs"`
			History []map[string]string `json:"history"`
		}
		if err := json.Unmarshal(img.Blobs[m.Config.Digest], &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.Created != "2025-12-06T05:46:40Z" || cfg.Config.User != "65532:65532" ||
			len(cfg.Config.Entrypoint) != 1 || cfg.Config.Entrypoint[0] != "/usr/local/bin/kelso" || cfg.Config.Cmd != nil ||
			len(cfg.Config.Env) != 1 || cfg.Config.Labels["base"] != "yes" || cfg.Config.Labels["org.opencontainers.image.version"] != "v0.2.0" ||
			len(cfg.RootFS.DiffIDs) != 2 || len(cfg.History) != 2 || cfg.History[1]["created_by"] != "test" {
			t.Fatalf("config %+v", cfg)
		}
		// The new layer holds the binary for this platform, with its parent directories.
		gz := img.Blobs[m.Layers[1].Digest]
		raw, err := gunzipForTest(gz)
		if err != nil {
			t.Fatal(err)
		}
		if DigestOf(raw) != cfg.RootFS.DiffIDs[1] {
			t.Fatal("diff id doesn't match the layer")
		}
		items := readTar(t, raw)
		last := items[len(items)-1]
		if last.Name != "usr/local/bin/kelso" || last.Mode != 0o555 || last.Data != md.Platform.Architecture+" binary" {
			t.Fatalf("layer %+v", items)
		}
	}
}

func TestBuildImageRefuses(t *testing.T) {
	base, _, _ := fakeBase(t)
	s := testImageSpec()
	s.Binaries = map[string][]byte{"linux/s390x": []byte("x")}
	if _, err := BuildImage(base, s); err == nil {
		t.Fatal("accepted a platform the base doesn't have")
	}
	s = testImageSpec()
	s.Path = "usr/local/bin/kelso"
	if _, err := BuildImage(base, s); err == nil {
		t.Fatal("accepted a relative path")
	}
	s = testImageSpec()
	s.Binaries = nil
	if _, err := BuildImage(base, s); err == nil {
		t.Fatal("accepted no binaries")
	}
}

func buildLayout(t testing.TB) ([]byte, string) {
	t.Helper()
	base, _, _ := fakeBase(t)
	img, err := BuildImage(base, testImageSpec())
	if err != nil {
		t.Fatal(err)
	}
	lay, err := Layout(img, "ghcr.io/viakelso/kelso-gateway", "v0.2.0", time.Unix(1765000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	return lay, img.Index.Digest
}

func TestLayoutRoundTrip(t *testing.T) {
	lay, digest := buildLayout(t)
	lay2, _ := buildLayout(t)
	if !bytes.Equal(lay, lay2) {
		t.Fatal("layout bytes differ between two builds")
	}
	got, err := CheckLayout(bytes.NewReader(lay))
	if err != nil {
		t.Fatal(err)
	}
	if got != digest {
		t.Fatalf("CheckLayout = %s, want %s", got, digest)
	}
	for _, it := range readTar(t, lay) {
		if it.Name == "index.json" && !strings.Contains(it.Data, `"io.containerd.image.name":"ghcr.io/viakelso/kelso-gateway:v0.2.0"`) {
			t.Fatalf("index.json %s", it.Data)
		}
	}
}

// appendEntry adds one more tar entry after the given layout's entries (a duplicate name, an odd directory).
func appendEntry(t *testing.T, lay []byte, h *tar.Header, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tr := tar.NewReader(bytes.NewReader(lay))
	for {
		hh, err := tr.Next()
		if err != nil {
			break
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(hh); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	h.Size = int64(len(data))
	if err := tw.WriteHeader(h); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestCheckLayoutRefusesDuplicatesAndOddDirectories(t *testing.T) {
	lay, _ := buildLayout(t)
	var index []byte
	for _, it := range readTar(t, lay) {
		if it.Name == "index.json" {
			index = []byte(it.Data)
		}
	}
	for name, l := range map[string][]byte{
		"index.json twice": appendEntry(t, lay, &tar.Header{Name: "index.json", Mode: 0o644, Typeflag: tar.TypeReg}, index),
		"oci-layout twice": appendEntry(t, lay, &tar.Header{Name: "oci-layout", Mode: 0o644, Typeflag: tar.TypeReg}, []byte(`{"imageLayoutVersion":"1.0.0"}`)),
		"odd directory":    appendEntry(t, lay, &tar.Header{Name: "etc/", Mode: 0o755, Typeflag: tar.TypeDir}, nil),
	} {
		if d, err := CheckLayout(bytes.NewReader(l)); err == nil {
			t.Errorf("%s: accepted, index %s", name, d)
		}
	}
}

// rewriteLayout rebuilds a layout tar with edit applied to its files.
func rewriteLayout(t *testing.T, lay []byte, edit func(files map[string][]byte)) []byte {
	t.Helper()
	files := map[string][]byte{}
	for _, it := range readTar(t, lay) {
		if it.Typeflag == tar.TypeReg {
			files[it.Name] = []byte(it.Data)
		}
	}
	edit(files)
	var entries []Entry
	for n, d := range files {
		entries = append(entries, Entry{Name: n, Mode: 0o644, Data: d})
	}
	var b bytes.Buffer
	if err := WriteTar(&b, entries, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestCheckLayoutRefuses(t *testing.T) {
	lay, digest := buildLayout(t)
	blobName := func(files map[string][]byte, pred func(string) bool) string {
		for n := range files {
			if strings.HasPrefix(n, "blobs/") && pred(n) {
				return n
			}
		}
		t.Fatal("no such blob")
		return ""
	}
	cases := map[string]func(files map[string][]byte){
		"changed byte in a blob": func(f map[string][]byte) {
			n := blobName(f, func(n string) bool { return len(f[n]) > 100 })
			f[n] = bytes.Clone(f[n])
			f[n][len(f[n])/2] ^= 1
		},
		"missing blob": func(f map[string][]byte) {
			delete(f, blobName(f, func(n string) bool { return len(f[n]) > 100 }))
		},
		"missing index blob": func(f map[string][]byte) { delete(f, "blobs/sha256/"+strings.TrimPrefix(digest, "sha256:")) },
		"extra blob": func(f map[string][]byte) {
			f["blobs/sha256/"+strings.TrimPrefix(DigestOf([]byte("extra")), "sha256:")] = []byte("extra")
		},
		"extra file":      func(f map[string][]byte) { f["README"] = []byte("x") },
		"no oci-layout":   func(f map[string][]byte) { delete(f, "oci-layout") },
		"bad oci-layout":  func(f map[string][]byte) { f["oci-layout"] = []byte(`{"imageLayoutVersion":"2.0.0"}`) },
		"no index.json":   func(f map[string][]byte) { delete(f, "index.json") },
		"two images":      func(f map[string][]byte) { f["index.json"] = twoImages(t, f["index.json"]) },
		"index trailing":  func(f map[string][]byte) { f["index.json"] = append(bytes.Clone(f["index.json"]), []byte("{}")...) },
		"bad blob name":   func(f map[string][]byte) { f["blobs/sha256/xyz"] = []byte("x") },
		"blob in sha512/": func(f map[string][]byte) { f["blobs/sha512/abc"] = []byte("x") },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			if d, err := CheckLayout(bytes.NewReader(rewriteLayout(t, lay, edit))); err == nil {
				t.Fatalf("accepted, index %s", d)
			}
		})
	}
	if _, err := CheckLayout(bytes.NewReader(lay[:len(lay)/2])); err == nil {
		t.Fatal("accepted a truncated layout")
	}
}

func twoImages(t *testing.T, idx []byte) []byte {
	var top Index
	if err := json.Unmarshal(idx, &top); err != nil {
		t.Fatal(err)
	}
	top.Manifests = append(top.Manifests, top.Manifests[0])
	b, err := json.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func FuzzCheckLayout(f *testing.F) {
	lay, _ := buildLayout(f)
	f.Add(lay)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = CheckLayout(bytes.NewReader(data))
	})
}
