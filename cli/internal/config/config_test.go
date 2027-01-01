package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	kelso "viakelso.com/kelso/sdk/go"
)

func store(t *testing.T) Store { return Store{Dir: filepath.Join(t.TempDir(), "kelso")} }

func TestConfigRoundTrip(t *testing.T) {
	s := store(t)
	c, err := s.Load()
	if err != nil || c.Gateway != "" {
		t.Fatalf("empty config: %v %+v", err, c)
	}
	c.Gateway = "https://g.example"
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(s.Dir, ConfigFile))
	di, _ := os.Stat(s.Dir)
	if runtime.GOOS != "windows" && (fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700) {
		t.Fatalf("modes %v %v", fi.Mode(), di.Mode())
	}
	c2, err := s.Load()
	if err != nil || c2.Gateway != "https://g.example" {
		t.Fatalf("%v %+v", err, c2)
	}
}

func TestRefusesFilesOthersCanRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	s := store(t)
	_ = s.Save(&Config{Gateway: "https://g.example"})
	p := filepath.Join(s.Dir, ConfigFile)
	if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // G302: the test makes the file readable on purpose
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrPermissions) || !strings.Contains(err.Error(), p+" is readable") ||
		!strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("err = %v", err)
	}
	_ = os.Chmod(p, 0o600)
	_ = os.Chmod(s.Dir, 0o755) //nolint:gosec // G302: the test opens the directory on purpose
	if _, err := s.Load(); !errors.Is(err, ErrPermissions) || !strings.Contains(err.Error(), "directory "+s.Dir) ||
		!strings.Contains(err.Error(), "chmod 700") || strings.Contains(strings.ReplaceAll(err.Error(), s.Dir, ""), "600") {
		t.Fatalf("open directory: err = %v", err)
	}
}

func TestRefusesSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	s := store(t)
	_ = os.MkdirAll(s.Dir, 0o700)
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	_ = os.WriteFile(target, []byte(`{"refresh_token":"x"}`), 0o600)
	if err := os.Symlink(target, filepath.Join(s.Dir, TokensFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Tokens().Load(t.Context()); err == nil {
		t.Fatal("symlinked tokens accepted")
	}
}

func TestTokenFile(t *testing.T) {
	s := store(t)
	tf := s.Tokens()
	if _, err := tf.Load(t.Context()); !errors.Is(err, kelso.ErrSignedOut) {
		t.Fatalf("err = %v", err)
	}
	rt := canary.Refresh("cli-config")
	if err := tf.Update(t.Context(), func(*kelso.Tokens) (*kelso.Tokens, error) {
		return &kelso.Tokens{Refresh: rt}, nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := tf.Load(t.Context())
	if err != nil || got.Refresh != rt {
		t.Fatalf("%v %+v", err, got)
	}
	if err := tf.Update(t.Context(), func(*kelso.Tokens) (*kelso.Tokens, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := tf.Load(t.Context()); !errors.Is(err, kelso.ErrSignedOut) {
		t.Fatalf("not removed: %v", err)
	}
}

// TestUpdateIsExclusive: concurrent read-modify-write cycles through separate lock file handles never lose an
// update, which is what keeps two processes from both spending one refresh token.
func TestUpdateIsExclusive(t *testing.T) {
	s := store(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.Tokens().Update(context.Background(), func(cur *kelso.Tokens) (*kelso.Tokens, error) {
				if cur == nil {
					cur = &kelso.Tokens{}
				}
				cur.Refresh += "x"
				return cur, nil
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	got, _ := s.Tokens().Load(t.Context())
	if len(got.Refresh) != 20 {
		t.Fatalf("lost updates: %d of 20", len(got.Refresh))
	}
}

func TestFileKeystore(t *testing.T) {
	s := store(t)
	ks := FileKeystore{S: s}
	k, created, err := LoadOrCreateKey(ks)
	if err != nil || !created {
		t.Fatalf("%v %v", err, created)
	}
	k2, created, err := LoadOrCreateKey(ks)
	if err != nil || created || k2.Thumbprint() != k.Thumbprint() {
		t.Fatalf("reload: %v %v", err, created)
	}
	if err := ks.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Load(); err == nil {
		t.Fatal("deleted key loads")
	}
}

func TestChooseKeystoreHonoursEnv(t *testing.T) {
	s := store(t)
	env := func(v string) func(string) string { return func(string) string { return v } }
	if _, ok := ChooseKeystore(s, env("file")).(FileKeystore); !ok {
		t.Fatal("file")
	}
	if _, ok := ChooseKeystore(s, env("keychain")).(KeychainKeystore); !ok {
		t.Fatal("keychain")
	}
}

// TestWriteRefusesASharedDirectory: state is never written into a directory other users can list or enter.
func TestWriteRefusesASharedDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	dir := filepath.Join(t.TempDir(), "kelso")
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // G301: on purpose
		t.Fatal(err)
	}
	s := Store{Dir: dir}
	if err := s.Save(&Config{Gateway: "https://g"}); !errors.Is(err, ErrPermissions) {
		t.Fatalf("saved into a 0755 directory: %v", err)
	}
	if err := s.Tokens().Update(t.Context(), func(*kelso.Tokens) (*kelso.Tokens, error) {
		return &kelso.Tokens{Refresh: "x"}, nil
	}); err == nil {
		t.Fatal("tokens written into a 0755 directory")
	}
}

func TestAuditState(t *testing.T) {
	s := store(t)
	ctx := context.Background()
	a, err := s.LoadAudit()
	if err != nil || a.Checkpoint != "" || a.Verified != nil {
		t.Fatalf("empty state: %v %+v", err, a)
	}
	if err := s.UpdateAudit(ctx, func(a *AuditState) error {
		a.Origin, a.Checkpoint = "kelso.test/t/wsp_x", "note\n"
		a.Verified = &AuditVerified{Size: 3, Chain: make([]byte, 32), Frontier: [][]byte{make([]byte, 32)}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(s.Dir, AuditFile)); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// A failing update saves nothing.
	boom := errors.New("boom")
	if err := s.UpdateAudit(ctx, func(a *AuditState) error { a.Checkpoint = "other\n"; return boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	a, err = s.LoadAudit()
	if err != nil || a.Checkpoint != "note\n" || a.Verified.Size != 3 || len(a.Verified.Frontier) != 1 {
		t.Fatalf("%v %+v", err, a)
	}
	// Concurrent updates are serialized: each sees the previous one's result.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := s.UpdateAudit(ctx, func(a *AuditState) error { a.Verified.Size++; return nil }); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if a, _ := s.LoadAudit(); a.Verified.Size != 11 {
		t.Fatalf("lost updates: %d", a.Verified.Size)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, AuditFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadAudit(); err == nil {
		t.Fatal("invalid audit.json accepted")
	}
}

// A profile keeps its 50 newest reads, none over 30 days.
func TestOldReadsAreForgotten(t *testing.T) {
	s, now := store(t), time.Now()
	id := func(i int) string { return "aaaaaa" + string(rune('a'+i/26)) + string(rune('a'+i%26)) }
	for i := range 60 {
		if err := s.SaveRead(&Read{ID: id(i), Op: "a.b@1"}); err != nil {
			t.Fatal(err)
		}
		at := now.Add(-time.Duration(i) * 24 * time.Hour / 2)
		if i == 5 {
			at = now.Add(-31 * 24 * time.Hour)
		}
		if err := os.Chtimes(filepath.Join(s.Dir, readFile(id(i))), at, at); err != nil {
			t.Fatal(err)
		}
	}
	s.SweepReads(now)
	for i := range 60 {
		_, err := s.LoadRead(id(i))
		if kept := err == nil; kept != (i < 51 && i != 5) {
			t.Errorf("read %d: kept %v", i, kept)
		}
	}
}
