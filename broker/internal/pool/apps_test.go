package pool

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant"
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

// An older register that is brought back beside the present keys names secrets that were destroyed since. The secret before is
// then left out. Without its present secret an app says so, and a new one is enough to go on.
func TestAnOlderRegisterBesideThePresentKeys(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		since string
		do    func(t *testing.T, s *Apps)
		opens bool
	}{
		{"the overlap ended", func(t *testing.T, s *Apps) {
			if err := s.ForgetPrevious(ctx, "github", "client"); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"replaced twice", func(t *testing.T, s *Apps) {
			enter(t, s, "client", "", "third")
			enter(t, s, "client", "", "fourth")
		}, false},
		{"removed", func(t *testing.T, s *Apps) {
			if err := s.Remove(ctx, "github", "client"); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.since, func(t *testing.T) {
			s, kr, dir := newApps(t)
			enter(t, s, "client", "", "first")
			enter(t, s, "client", "", "second")
			_ = s.r.Close()
			path := filepath.Join(dir, "pool.db")
			backup, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			again := func() *Apps {
				r, err := open(t, dir, false)
				if err != nil {
					t.Fatal(err)
				}
				return r.Apps(kr)
			}
			s = again()
			tc.do(t, s)
			_ = s.r.Close()
			if err := os.WriteFile(path, backup, 0o600); err != nil { //nolint:gosec // the test's own folder
				t.Fatal(err)
			}
			s = again()
			if tc.opens {
				if got := secrets(t, s, "client"); !slices.Equal(got, []string{"second"}) {
					t.Errorf("secrets %v", got)
				}
			} else if cs, err := s.Open(ctx, "github", "client"); len(cs) != 0 || !keyGone(err) {
				t.Errorf("%d secrets, %v; want none, and why", len(cs), err)
			}
			enter(t, s, "client", "", "new")
			want := []string{"new"}
			if tc.opens {
				want = []string{"new", "second"}
			}
			if got := secrets(t, s, "client"); !slices.Equal(got, want) {
				t.Errorf("after a new one: secrets %v, want %v", got, want)
			}
		})
	}
}

// changingKeys lets something happen between reading an app and opening its secret.
type changingKeys struct {
	keywrap.KeyWrapper
	meanwhile func()
}

func (k *changingKeys) Unwrap(ctx context.Context, w keywrap.WrappedKey, aad []byte) ([]byte, error) {
	if do := k.meanwhile; do != nil {
		k.meanwhile = nil
		do()
	}
	return k.KeyWrapper.Unwrap(ctx, w, aad)
}

// An app that changes while it is used is read again. Then it is asked again, too, who may use it: another product's app with the
// same client id never takes its place.
func TestAnAppChangesWhileItIsUsed(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		meanwhile string
		do        func(t *testing.T, s *Apps)
		want      string // the present secret, "" for no app
	}{
		{"replaced twice", func(t *testing.T, s *Apps) {
			enter(t, s, "client", "", "second")
			enter(t, s, "client", "", "third")
		}, "third"},
		{"refused and replaced twice", func(t *testing.T, s *Apps) {
			if err := s.Allow("github", "client", app1, false); err != nil {
				t.Fatal(err)
			}
			enter(t, s, "client", "", "second")
			enter(t, s, "client", "", "third")
		}, ""},
		{"removed", func(t *testing.T, s *Apps) {
			if err := s.Remove(ctx, "github", "client"); err != nil {
				t.Fatal(err)
			}
		}, ""},
		{"another product's now", func(t *testing.T, s *Apps) {
			if err := s.Remove(ctx, "github", "client"); err != nil {
				t.Fatal(err)
			}
			enter(t, s, "client", app2, "theirs")
		}, ""},
	} {
		t.Run(tc.meanwhile, func(t *testing.T) {
			s, kr, _ := newApps(t)
			enter(t, s, "client", "", "first")
			if err := s.Allow("github", "client", app1, true); err != nil {
				t.Fatal(err)
			}
			s.kw = &changingKeys{KeyWrapper: kr, meanwhile: func() { tc.do(t, s) }}
			cs, err := s.Of(app1).Use(ctx, "github", "client")
			if tc.want == "" {
				if len(cs) != 0 || !errors.Is(err, ErrNoApp) {
					t.Errorf("%d secrets, %v; want ErrNoApp", len(cs), err)
				}
				return
			}
			if err != nil || len(cs) == 0 {
				t.Fatalf("%d secrets, %v", len(cs), err)
			}
			if b, err := cs[0].SecretFor(tokenServer); err != nil || string(b) != tc.want {
				t.Errorf("secret %q, %v; want %q", b, err, tc.want)
			}
		})
	}
}

// The secrets that open are those of the very app whose use was allowed, also when another product's app has its client id a moment later.
func TestAnAppChangesAfterItsUseWasAllowed(t *testing.T) {
	ctx := context.Background()
	s, _, _ := newApps(t)
	enter(t, s, "client", "", "first")
	if err := s.Allow("github", "client", app1, true); err != nil {
		t.Fatal(err)
	}
	asked := 0
	cs, err := s.openFor(ctx, "github", "client", func(a OAuthApp) error {
		asked++
		if !a.MayUse(app1) {
			return ErrNoApp
		}
		if err := s.Remove(ctx, "github", "client"); err != nil {
			t.Fatal(err)
		}
		enter(t, s, "client", app2, "theirs")
		return nil
	})
	if len(cs) != 0 || !errors.Is(err, ErrNoApp) || asked != 2 {
		t.Errorf("%d secrets, %v, asked %d times; want ErrNoApp at the second time", len(cs), err, asked)
	}
}

// A host that enters the same secret again, say because the command failed after it was stored, keeps the one that the service may
// still go by.
func TestTheSameSecretAgain(t *testing.T) {
	s, kr, _ := newApps(t)
	enter(t, s, "client", "", "first")
	enter(t, s, "client", "", "second")
	row, _, err := s.row("github", "client")
	if err != nil {
		t.Fatal(err)
	}
	enter(t, s, "client", "", "second")
	if got := secrets(t, s, "client"); !slices.Equal(got, []string{"second", "first"}) {
		t.Errorf("secrets %v", got)
	}
	if n := len(kr.Versions(keywrap.WorkspaceID(row.Secret.Space), keywrap.PurposeCredential)); n != 0 {
		t.Errorf("%d keys of the secret's former copy are left", n)
	}
}

// The host's log says which app is missing for whom or can't be opened, and not at every call. One trouble doesn't hide the next.
func TestTheLogNamesAMissingApp(t *testing.T) {
	ctx := context.Background()
	s, kr, _ := newApps(t)
	var said bytes.Buffer
	s.Log = slog.New(slog.NewTextHandler(&said, nil))
	enter(t, s, "client", "", "first")
	of := s.Of(app1)
	for range 3 {
		if _, err := of.ForSignIn("gitlab"); !errors.Is(err, ErrNoApp) {
			t.Error(err)
		}
		if _, err := of.Use(ctx, "github", "client"); !errors.Is(err, ErrNoApp) {
			t.Error(err)
		}
		if _, err := of.Use(ctx, "github", "gone"); !errors.Is(err, ErrNoApp) {
			t.Error(err)
		}
	}
	if err := s.Allow("github", "client", app1, true); err != nil {
		t.Fatal(err)
	}
	row, _, err := s.row("github", "client")
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.ScheduleDestroy(ctx, keywrap.WorkspaceID(row.Secret.Space), 0); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := of.Use(ctx, "github", "client"); !keyGone(err) {
			t.Error(err)
		}
	}
	lines := strings.Split(strings.TrimSpace(said.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("%d lines:\n%s", len(lines), &said)
	}
	for i, want := range [][]string{{"connector=gitlab"}, {"connector=github", "client_id=client"}, {"connector=github", "client_id=gone"},
		{"can't be opened", "connector=github", "client_id=client"}} {
		for _, w := range append(want, "managing_app="+app1) {
			if !strings.Contains(lines[i], w) {
				t.Errorf("line %d lacks %s: %s", i, w, lines[i])
			}
		}
	}
}

// An app that is there and of no use is in the host's log as well, once for each reason, and the line says who has the secret.
func TestTheLogNamesAnAppOfNoUse(t *testing.T) {
	s, _, _ := newApps(t)
	var said bytes.Buffer
	s.Log = slog.New(slog.NewTextHandler(&said, nil))
	enter(t, s, "shared", "", "host-secret")
	enter(t, s, "own", app1, "own-secret")
	for range 2 {
		for _, client := range []string{"shared", "own"} {
			s.Of(app1).NoUse("github", client, grant.RefusalOAuthClientRejected)
			s.Of(app1).NoUse("github", client, grant.RefusalCredentialMoved)
		}
	}
	lines := strings.Split(strings.TrimSpace(said.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("%d lines:\n%s", len(lines), &said)
	}
	for i, want := range []string{"the service refuses", "wasn't entered for the server", "the service refuses", "wasn't entered for the server"} {
		client := []string{"shared", "own"}[i/2]
		if l := lines[i]; !strings.Contains(l, want) || !strings.Contains(l, "connector=github client_id="+client+" managing_app="+app1) ||
			strings.Contains(l, "its owner has to give you the secret") != (client == "own") || strings.Contains(l, "-secret") {
			t.Errorf("line %d: %s", i, l)
		}
	}
}

// keepingKeys fails to destroy keys: all, or one key space's.
type keepingKeys struct {
	keywrap.KeyWrapper
	destroy error
	only    keywrap.WorkspaceID
}

func (k *keepingKeys) ScheduleDestroy(ctx context.Context, w keywrap.WorkspaceID, after time.Duration) error {
	if k.destroy != nil && (k.only == "" || k.only == w) {
		return k.destroy
	}
	return k.KeyWrapper.ScheduleDestroy(ctx, w, after)
}

// A key that couldn't be destroyed is destroyed by the next change, keeps no other, and the host hears that the change itself is made.
func TestTheKeyOfAFormerSecretGoesLater(t *testing.T) {
	ctx := context.Background()
	s, kr, _ := newApps(t)
	keys := &keepingKeys{KeyWrapper: kr}
	s.kw = keys
	left := func(x *appSecret) int {
		return len(kr.Versions(keywrap.WorkspaceID(x.Space), keywrap.PurposeCredential))
	}
	previous := func(client string) *appSecret {
		t.Helper()
		row, _, err := s.row("github", client)
		if err != nil || row.Previous == nil {
			t.Fatalf("no secret before: %v", err)
		}
		return row.Previous
	}
	enter(t, s, "client", "", "first")
	enter(t, s, "client", "", "second")
	first := previous("client")
	keys.destroy = errors.New("no backend")
	if err := s.ForgetPrevious(ctx, "github", "client"); !errors.Is(err, ErrKeyLeft) {
		t.Errorf("the host isn't told that only the key is still there: %v", err)
	}
	if got := secrets(t, s, "client"); !slices.Equal(got, []string{"second"}) {
		t.Errorf("secrets %v", got)
	}
	if _, err := s.SetSecret(ctx, "github", "client", "", []string{tokenServer}, []byte("third")); !errors.Is(err, ErrKeyLeft) {
		t.Errorf("the host isn't told that the secret is stored: %v", err)
	}
	if got := secrets(t, s, "client"); !slices.Equal(got, []string{"third", "second"}) {
		t.Errorf("secrets %v", got)
	}
	if _, err := s.SetSecret(ctx, "github", "client", app1, []string{tokenServer}, []byte("x")); !errors.Is(err, ErrAppFixed) || errors.Is(err, ErrKeyLeft) {
		t.Errorf("a refused change is reported as made: %v", err)
	}
	// One that still fails keeps no other, in whichever order they come.
	for _, client := range []string{"a", "b", "c", "d"} {
		keys.only = keywrap.WorkspaceID(first.Space)
		_, _ = s.SetSecret(ctx, "github", client, "", []string{tokenServer}, []byte("one"))
		_, _ = s.SetSecret(ctx, "github", client, "", []string{tokenServer}, []byte("two"))
		before := previous(client)
		if err := s.ForgetPrevious(ctx, "github", client); !errors.Is(err, ErrKeyLeft) {
			t.Errorf("%s: %v", client, err)
		}
		if left(before) != 0 {
			t.Errorf("%s: its key is left because another one couldn't be destroyed", client)
		}
	}
	keys.destroy = nil
	enter(t, s, "other", "", "x")
	if left(first) != 0 {
		t.Error("the key of the former secret is left")
	}
}

// stoppingKeys ends the process, as far as the register can tell, right after a key was made.
type stoppingKeys struct {
	keywrap.KeyWrapper
	r    *Register
	made keywrap.WorkspaceID
}

func (k *stoppingKeys) Rotate(ctx context.Context, w keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	ref, err := k.KeyWrapper.Rotate(ctx, w, p)
	k.made = w
	_ = k.r.Close()
	return ref, err
}

// A key whose secret never got into the register is known to the next start, which destroys it.
func TestACrashWhileASecretIsEnteredLeavesNoKey(t *testing.T) {
	ctx := context.Background()
	s, kr, dir := newApps(t)
	keys := &stoppingKeys{KeyWrapper: kr, r: s.r}
	s.kw = keys
	if _, err := s.SetSecret(ctx, "github", "client", "", []string{tokenServer}, []byte("x")); err == nil {
		t.Fatal("the secret was stored")
	}
	if len(kr.Versions(keys.made, keywrap.PurposeCredential)) != 1 {
		t.Fatal("no key was made")
	}
	r, err := open(t, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Apps(kr).EndKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if len(kr.Versions(keys.made, keywrap.PurposeCredential)) != 0 {
		t.Error("the key is left, and nobody knows of it")
	}
}
