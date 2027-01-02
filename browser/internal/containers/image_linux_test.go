package containers

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func imageFile(t *testing.T, root, name, content string) string {
	t.Helper()
	dir, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := dir.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, name)
	return file
}

func imageScript(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "image", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The inventory ties every installed package to its complete copyright record and exact source version.
func TestImagePackageInventory(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			root, out := t.TempDir(), t.TempDir()
			imageFile(t, root, "var/lib/dpkg/status", "Package: test-package\nStatus: install ok installed\nArchitecture: "+arch+"\nVersion: 1.0-1\nSource: test-source (2.0-3)\nMaintainer: Test <test@example.invalid>\nDescription: fixture\n\n")
			copyright := imageFile(t, root, "usr/share/doc/test-package/copyright", "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\nFiles: *\nLicense: MIT\n fixture license text\n")
			imageFile(t, root, "usr/share/common-licenses/GPL-2", "fixture shared license text\n")
			run := func() ([]byte, error) {
				return exec.CommandContext(t.Context(), "sh", imageScript(t, "package-inventory"), root, out).CombinedOutput() //nolint:gosec // G204: a fixed repository script and private fixture directories.
			}
			if b, err := run(); err != nil {
				t.Fatalf("inventory: %v\n%s", err, b)
			}
			b, err := os.ReadFile(filepath.Join(out, "packages.tsv"))
			packageName := "test-package"
			if arch == "arm64" {
				packageName += ":arm64"
			}
			if err != nil || !strings.Contains(string(b), packageName+"\t1.0-1\t"+arch+"\ttest-source\t2.0-3\tMIT\thttps://snapshot.debian.org/package/test-source/2.0-3/") {
				t.Fatalf("inventory: %s, %v", b, err)
			}
			original, err := os.ReadFile(copyright)
			if err != nil {
				t.Fatal(err)
			}
			kept, err := os.ReadFile(filepath.Join(out, "copyright", "test-package"))
			if err != nil || string(kept) != string(original) {
				t.Fatalf("copyright changed: %v", err)
			}
			shared, err := os.ReadFile(filepath.Join(out, "common-licenses", "GPL-2"))
			if err != nil || string(shared) != "fixture shared license text\n" {
				t.Fatalf("shared license missing: %s, %v", shared, err)
			}
			if err := os.Remove(copyright); err != nil {
				t.Fatal(err)
			}
			if b, err := run(); err == nil || !strings.Contains(string(b), "no copyright record for test-package") {
				t.Fatalf("accepted missing copyright: %s, %v", b, err)
			}
		})
	}
}

// A source refresh validates both dates before replacing either pin, and never fetches for malformed or future input.
func TestImageSnapshotRefresh(t *testing.T) {
	root := t.TempDir()
	script, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "browser-image-snapshot.sh"))
	if err != nil {
		t.Fatal(err)
	}
	refresh := imageFile(t, root, "scripts/browser-image-snapshot.sh", string(script))
	original := "ARG DEBIAN_SNAPSHOT=20000101T000000Z\nARG DEBIAN_SECURITY_SNAPSHOT=20000101T000000Z\nFROM pinned@sha256:unchanged\n"
	file := imageFile(t, root, "browser/image/Dockerfile", original)
	log := filepath.Join(root, "fetches")
	curl := imageFile(t, root, "bin/curl", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$FETCH_LOG\"\ncase \"$*\" in *debian-security*) [ \"${FAIL_SECURITY:-}\" != yes ] ;; esac\n")
	if err := os.Chmod(curl, 0o700); err != nil { //nolint:gosec // G302: this private fixture must be executable.
		t.Fatal(err)
	}
	run := func(stamp string, fail bool) ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), "bash", refresh, stamp) //nolint:gosec // G204: a copied repository script and fixed test timestamps.
		cmd.Env = append(os.Environ(), "PATH="+filepath.Dir(curl)+":"+os.Getenv("PATH"), "FETCH_LOG="+log)
		if fail {
			cmd.Env = append(cmd.Env, "FAIL_SECURITY=yes")
		}
		return cmd.CombinedOutput()
	}
	if b, err := run("20000230T000000Z", false); err == nil {
		t.Fatalf("invalid date accepted: %s", b)
	}
	if b, err := run("99990101T000000Z", false); err == nil {
		t.Fatalf("future date accepted: %s", b)
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatalf("invalid date fetched: %v", err)
	}
	if b, err := run("20000201T000000Z", true); err == nil {
		t.Fatalf("missing security snapshot accepted: %s", b)
	}
	b, err := os.ReadFile(file)
	if err != nil || string(b) != original {
		t.Fatalf("partly changed pins: %s, %v", b, err)
	}
	if b, err := run("20000201T000000Z", false); err != nil {
		t.Fatalf("refresh: %v\n%s", err, b)
	}
	b, err = os.ReadFile(file)
	if err != nil || strings.Count(string(b), "20000201T000000Z") != 2 || !strings.Contains(string(b), "FROM pinned@sha256:unchanged") {
		t.Fatalf("wrong refresh: %s, %v", b, err)
	}
}

// Only the JPEG screencast plugins enter the runtime; neither an extra codec nor an ambiguous architecture can slip in.
func TestImageJPEGPlugins(t *testing.T) {
	for _, arch := range []string{"x86_64-linux-gnu", "aarch64-linux-gnu"} {
		t.Run(arch, func(t *testing.T) {
			root, out := t.TempDir(), t.TempDir()
			for _, name := range []string{"app", "videoconvertscale", "jpeg", "ximagesrc", "opus"} {
				imageFile(t, root, "usr/lib/"+arch+"/gstreamer-1.0/libgst"+name+".so", name)
			}
			var status strings.Builder
			for _, pkg := range []string{"gstreamer1.0-plugins-base", "gstreamer1.0-plugins-good"} {
				status.WriteString("Package: " + pkg + "\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\nMaintainer: Test <test@example.invalid>\nDescription: fixture\n\n")
				imageFile(t, root, "usr/share/doc/"+pkg+"/copyright", "License: LGPL-2.1+\n fixture\n")
			}
			imageFile(t, root, "var/lib/dpkg/status", status.String())
			run := func() ([]byte, error) {
				cmd := exec.CommandContext(t.Context(), "sh", imageScript(t, "jpeg-plugins"), root, out) //nolint:gosec // G204: a fixed repository script and private fixture directories.
				cmd.Env = append(os.Environ(), "PATH="+filepath.Dir(imageScript(t, "package-inventory"))+":"+os.Getenv("PATH"))
				return cmd.CombinedOutput()
			}
			if b, err := run(); err != nil {
				t.Fatalf("copy plugins: %v\n%s", err, b)
			}
			files, err := os.ReadDir(filepath.Join(out, "lib"))
			if err != nil || len(files) != 4 {
				t.Fatalf("wrong plugins: %+v, %v", files, err)
			}
			if _, err := os.Stat(filepath.Join(out, "lib", "libgstopus.so")); !os.IsNotExist(err) {
				t.Fatalf("copied unused codec: %v", err)
			}
			ambiguous := imageFile(t, root, "usr/lib/other/gstreamer-1.0/libgstapp.so", "other architecture")
			if b, err := run(); err == nil || !strings.Contains(string(b), "missing or ambiguous plugin: app") {
				t.Fatalf("accepted ambiguous architecture: %s, %v", b, err)
			}
			if err := os.Remove(ambiguous); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(root, "usr/lib", arch, "gstreamer-1.0/libgstjpeg.so")); err != nil {
				t.Fatal(err)
			}
			if b, err := run(); err == nil || !strings.Contains(string(b), "missing or ambiguous plugin: jpeg") {
				t.Fatalf("accepted missing JPEG plugin: %s, %v", b, err)
			}
		})
	}
}

// A checkout made with a strict umask has files that only root could read in the image. Chromium runs as another user and
// ignores a policy it can't read, so what an image takes from the checkout names its mode.
func TestImageModesDontFollowTheCheckout(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "image", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	stage, seen := "", 0
	for line := range strings.Lines(strings.ReplaceAll(string(b), "\\\n", " ")) {
		f := strings.Fields(line)
		if len(f) == 4 && f[0] == "FROM" {
			stage = f[3]
		}
		if len(f) == 0 || f[0] != "COPY" || strings.Contains(line, "--from=") {
			continue
		}
		// The other stages build as root; only their licences are carried on as they are.
		if stage != "browser" && stage != "worker" && f[len(f)-1] != "/inventory/browser/LICENSE" && f[len(f)-1] != "/inventory/worker/LICENSE" {
			continue
		}
		seen++
		if !strings.Contains(line, "--chmod=0444 ") && !strings.Contains(line, "--chmod=0555 ") {
			t.Errorf("%s: a file with the checkout's mode: %s", stage, strings.TrimSpace(line))
		}
	}
	// COPY gives a folder that it makes the file's mode too, without the right to enter it.
	made, copied := strings.Index(string(b), "install -d /run/kelso /etc/chromium/policies/managed\n"), strings.Index(string(b), " /etc/chromium/policies/managed/kelso.json\n")
	if made < 0 || copied < made {
		t.Error("the policy's folder isn't made before the policy is copied")
	}
	if seen < 8 {
		t.Fatalf("only %d files of the checkout found in the images", seen)
	}
}

// Many sites sign people in with a cookie that has no end date. Chromium drops those when it closes unless it restores the
// last session, and then the last tabs would come back with them (TestProfileKeepsSessionCookies shows both for real).
func TestImageKeepsSessionCookiesAndNoTabs(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "image", "browser-policies.json"))
	if err != nil {
		t.Fatal(err)
	}
	var policy struct{ RestoreOnStartup int }
	if err := json.Unmarshal(b, &policy); err != nil || policy.RestoreOnStartup != 1 {
		t.Errorf("RestoreOnStartup is %d, %v; only 1 keeps session cookies", policy.RestoreOnStartup, err)
	}
	b, err = os.ReadFile(imageScript(t, "start-browser"))
	if err != nil {
		t.Fatal(err)
	}
	tabs, started := strings.Index(string(b), "\nrm -rf /profile/Default/Sessions\n"), strings.Index(string(b), " chromium \"${flags[@]}\"")
	if tabs < 0 || started < tabs {
		t.Error("the last session's tabs aren't removed before Chromium starts")
	}
	if !strings.Contains(string(b[max(started, 0):]), " --profile-directory=Default ") {
		t.Error("Chromium may start in another profile folder than the one whose tabs are removed")
	}
}

// Saving prompts must be disabled by a machine policy, without overriding website cookies or storage.
func TestImageSavingPromptsPolicy(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "image", "browser-policies.json"))
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		PasswordManagerEnabled    *bool
		AutofillAddressEnabled    *bool
		AutofillCreditCardEnabled *bool
	}
	if err := json.Unmarshal(b, &policy); err != nil {
		t.Fatal(err)
	}
	for name, setting := range map[string]*bool{"passwords": policy.PasswordManagerEnabled, "addresses": policy.AutofillAddressEnabled, "cards": policy.AutofillCreditCardEnabled} {
		if setting == nil || *setting {
			t.Errorf("%s saving is enabled", name)
		}
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		t.Fatal(err)
	}
	for name := range all {
		if strings.Contains(name, "Cookie") || strings.Contains(name, "BrowsingData") || strings.Contains(name, "Storage") {
			t.Fatalf("site data policy added: %s", name)
		}
	}
}
