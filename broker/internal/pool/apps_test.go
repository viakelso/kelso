package pool

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

const tokenServer = "https://service.invalid"

func newApps(t *testing.T) (*Apps, *localfile.Keyring, string) {
	t.Helper()
	r, dir := newRegister(t)
	path := filepath.Join(dir, "keyring")
	if err := localfile.Create(path); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(path)
	if err != nil {
		t.Fatal(err)
	}
	return r.Apps(kr), kr, dir
}

func enter(t *testing.T, s *Apps, client, owner, secret string) {
	t.Helper()
	if _, err := s.SetSecret(context.Background(), "github", client, owner, []string{tokenServer}, []byte(secret)); err != nil {
		t.Fatal(err)
	}
}

func secrets(t *testing.T, s *Apps, client string) (out []string) {
	t.Helper()
	cs, err := s.Open(context.Background(), "github", client)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		b, err := c.SecretFor(tokenServer)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(b))
		if _, err := c.SecretFor("https://elsewhere.invalid"); !errors.As(err, new(*store.Moved)) {
			t.Errorf("the secret goes to a server it wasn't entered for: %v", err)
		}
	}
	return out
}

// A product's own app comes before the host's, which nobody may use until the host says so. Among several the last one is for new
// sign-ins, and the older one goes on for those that were made with it.
func TestWhichAppAProductSignsInWith(t *testing.T) {
	s, _, _ := newApps(t)
	is := func(managingApp, want string) {
		t.Helper()
		a, err := s.ForSignIn("github", managingApp)
		if want == "" {
			if !errors.Is(err, ErrNoApp) {
				t.Errorf("%q signs in with %q, %v; want none", managingApp, a.ClientID, err)
			}
		} else if err != nil || a.ClientID != want {
			t.Errorf("%q signs in with %q, %v; want %s", managingApp, a.ClientID, err, want)
		}
	}
	enter(t, s, "host-1", "", "a")
	is(app1, "")
	is("", "")
	if err := s.Allow("github", "host-1", app1, true); err != nil {
		t.Fatal(err)
	}
	is(app1, "host-1")
	is(app2, "")
	if _, err := s.ForSignIn("gitlab", app1); !errors.Is(err, ErrNoApp) {
		t.Errorf("an app serves another connector: %v", err)
	}
	enter(t, s, "own-1", app1, "b")
	enter(t, s, "own-2", app1, "c")
	enter(t, s, "host-2", "", "d")
	is(app1, "own-2")
	is(app2, "")
	if err := s.Allow("github", "own-1", app2, true); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("a product's own app was given to another one: %v", err)
	}
	if a, err := s.App("github", "own-1"); err != nil || !a.MayUse(app1) || a.MayUse(app2) {
		t.Errorf("the older app: %+v, %v", a, err)
	}
	if err := s.Allow("github", "host-1", app1, false); err != nil {
		t.Fatal(err)
	}
	if a, err := s.App("github", "host-1"); err != nil || a.MayUse(app1) {
		t.Errorf("an app that was taken back may still be used: %+v, %v", a, err)
	}
	if _, err := s.SetSecret(context.Background(), "github", "own-1", app2, []string{tokenServer}, []byte("x")); !errors.Is(err, ErrAppFixed) {
		t.Errorf("an app got another owner: %v", err)
	}
}

// The secret before stays until the host ends it or enters the next one. What is gone is gone with its key: an old copy of the
// register doesn't bring it back.
func TestReplacingTheSecretOfAnApp(t *testing.T) {
	ctx := context.Background()
	s, kr, dir := newApps(t)
	spaces := func() (n int) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, "keyring"))
		if err != nil {
			t.Fatal(err)
		}
		all, err := s.All()
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range all {
			row, _, err := s.row(a.Connector, a.ClientID)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range []*appSecret{&row.Secret, row.Previous} {
				if x != nil && len(kr.Versions(keywrap.WorkspaceID(x.Space), keywrap.PurposeCredential)) > 0 && bytes.Contains(b, []byte(x.Space)) {
					n++
				}
			}
		}
		return n
	}
	enter(t, s, "client", "", "first")
	first, _, err := s.row("github", "client")
	if err != nil {
		t.Fatal(err)
	}
	enter(t, s, "client", "", "second")
	if got := secrets(t, s, "client"); !slices.Equal(got, []string{"second", "first"}) || spaces() != 2 {
		t.Errorf("secrets %v with %d keys", got, spaces())
	}
	enter(t, s, "client", "", "third")
	if got := secrets(t, s, "client"); !slices.Equal(got, []string{"third", "second"}) || spaces() != 2 {
		t.Errorf("secrets %v with %d keys", got, spaces())
	}
	if _, err := s.open(ctx, first, first.Secret); !errors.Is(err, keywrap.ErrNotFound) && !errors.Is(err, keywrap.ErrDisabled) {
		t.Errorf("a secret that was replaced twice still opens: %v", err)
	}
	if err := s.ForgetPrevious(ctx, "github", "client"); err != nil {
		t.Fatal(err)
	}
	if got := secrets(t, s, "client"); !slices.Equal(got, []string{"third"}) || spaces() != 1 {
		t.Errorf("secrets %v with %d keys", got, spaces())
	}
	last, _, err := s.row("github", "client")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(ctx, "github", "client"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.open(ctx, last, last.Secret); err == nil {
		t.Error("the secret of a removed app still opens")
	}
	if _, err := s.Open(ctx, "github", "client"); !errors.Is(err, ErrNoApp) {
		t.Errorf("a removed app: %v", err)
	}
	// Nothing of a secret is readable in the files.
	for _, f := range []string{"pool.db", "keyring"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range []string{"first", "second", "third"} {
			if bytes.Contains(b, []byte(x)) {
				t.Errorf("%s holds a secret in the clear", f)
			}
		}
	}
}

// failingKeys fails when a key is made or destroyed.
type failingKeys struct {
	keywrap.KeyWrapper
	destroy error
}

func (k *failingKeys) ScheduleDestroy(ctx context.Context, w keywrap.WorkspaceID, after time.Duration) error {
	if k.destroy != nil {
		return k.destroy
	}
	return k.KeyWrapper.ScheduleDestroy(ctx, w, after)
}

// A key that couldn't be destroyed is destroyed by the next change.
func TestTheKeyOfAFormerSecretGoesLater(t *testing.T) {
	ctx := context.Background()
	s, kr, _ := newApps(t)
	keys := &failingKeys{KeyWrapper: kr}
	s.kw = keys
	enter(t, s, "client", "", "first")
	enter(t, s, "client", "", "second")
	row, _, err := s.row("github", "client")
	if err != nil {
		t.Fatal(err)
	}
	space := keywrap.WorkspaceID(row.Previous.Space)
	keys.destroy = errors.New("no backend")
	if err := s.ForgetPrevious(ctx, "github", "client"); err == nil {
		t.Error("nobody is told that the key is still there")
	}
	if got := secrets(t, s, "client"); !slices.Equal(got, []string{"second"}) {
		t.Errorf("secrets %v", got)
	}
	keys.destroy = nil
	enter(t, s, "other", "", "x")
	if n := len(kr.Versions(space, keywrap.PurposeCredential)); n != 0 {
		t.Errorf("%d keys of the former secret are left", n)
	}
}
