package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
)

// TestKeysRotateSigning (ADR-0047): keys rotate-signing rotates one purpose or all three against the database, with
// the overlap, refuses an overlap shorter than what the key signs lives, revokes the previous keys on request, and
// audits every rotation.
func TestKeysRotateSigning(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	r := initJSON(t, "--origin", "https://gw.test")
	ctx := context.Background()
	before := func() int64 {
		h, err := openHost(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		defer h.close()
		return unsequencedAudit(t, h)
	}()

	out := cli(t, "keys", "rotate-signing", "--purpose", "token-sign", "--overlap", "2h")
	if !strings.Contains(out, "token-sign: new key") || !strings.Contains(out, "verifies until") {
		t.Fatalf("output:\n%s", out)
	}
	for _, bad := range [][]string{
		{"keys", "rotate-signing"},
		{"keys", "rotate-signing", "--purpose", "data"},
		{"keys", "rotate-signing", "--purpose", "gateway-identity"},
		{"keys", "rotate-signing", "--purpose", "token-sign", "--overlap", "5m"},
		{"keys", "rotate-signing", "--purpose", "grant-sign", "--overlap", "1d", "--revoke-previous"},
		{"keys", "rotate-signing", "--purpose", "log-sign", "--overlap", "1h"}, // the log key has no overlap
	} {
		var o, e bytes.Buffer
		if err := run(ctx, bad, &o, &e); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
	out = cli(t, "keys", "rotate-signing", "--purpose", "all", "--revoke-previous")
	for _, want := range []string{"token-sign: revoked", "grant-sign: revoked", "log-sign: new key", "staged", "kelso-broker trust revoke-key", "stop the broker"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	wsp := h.cfg.Workspace
	if string(wsp) != r.Workspace {
		t.Fatalf("workspace %s; init made %s", wsp, r.Workspace)
	}
	for p, want := range map[keywrap.Purpose]int{keywrap.PurposeTokenSign: 1, keywrap.PurposeGrantSign: 1, keywrap.PurposeLogSign: 2} {
		vs, err := h.km.Verifiers(ctx, wsp, p)
		if err != nil || len(vs) != want {
			t.Errorf("%s verifiers: %d, %v; want %d", p, len(vs), err, want)
		}
	}
	if k, _ := h.km.Current(ctx, wsp, keywrap.PurposeTokenSign); k.Version != 3 || k.Status != keys.StatusActive {
		t.Errorf("token-sign after two rotations: %+v", k)
	}
	n := unsequencedAudit(t, h) - before
	if n != 4 {
		t.Errorf("%d audit entries since init; want 4 (one per rotation)", n)
	}
}

// TestScheduledSigningRotation: the serve loop rotates the signing keys whose schedule has come (keys.RotateEvery),
// once: a log key it staged is left to its checkpoint, and fresh keys are not due again.
func TestScheduledSigningRotation(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	ctx := context.Background()
	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	later := time.Now().Add(366 * 24 * time.Hour) // every signing purpose is due
	km := keys.New(h.db, keys.Envelope(h.kr, h.db), keys.WithClock(func() time.Time { return later }))
	g := &gateway{cfg: h.cfg, st: h.db, log: slog.New(slog.DiscardHandler), keys: km, audit: h.alog,
		clock: nowClock(func() time.Time { return later })}
	before := unsequencedAudit(t, h)
	wsp := h.cfg.Workspace
	for range 2 {
		if err := g.rotateDueSigningKeys(ctx, wsp); err != nil {
			t.Fatal(err)
		}
	}
	for p, want := range map[keywrap.Purpose]uint32{keywrap.PurposeTokenSign: 2, keywrap.PurposeGrantSign: 2, keywrap.PurposeLogSign: 1} {
		if k, err := km.Current(ctx, wsp, p); err != nil || k.Version != want {
			t.Errorf("%s active: v%d, %v; want v%d", p, k.Version, err, want)
		}
	}
	if staged, err := km.Staged(ctx, wsp, keywrap.PurposeLogSign); !staged || err != nil {
		t.Errorf("log-sign staged: %v, %v", staged, err)
	}
	if d, _ := km.Current(ctx, wsp, keywrap.PurposeData); d.Version != 1 {
		t.Errorf("the data key was rotated by the signing schedule: v%d", d.Version)
	}
	n := unsequencedAudit(t, h) - before
	if n != 3 {
		t.Errorf("%d audit entries since init; want 3 (one per rotation)", n)
	}
}

// A changed grant key is introduced by the keyset that the key before signs, which it can do only for a week. No broker may
// be there to ask for it in that time, so the job that changes the key stores the keyset too.
func TestScheduledRotationStoresTheKeyset(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	ctx := context.Background()
	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	clock := fakes.NewClock(time.Now())
	km := keys.New(h.db, keys.Envelope(h.kr, h.db), keys.WithClock(clock.Now))
	idn, err := openIdentity(ctx, h.db, db.IdentityDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer idn.Close()
	hub, err := tunnelhub.New(tunnelhub.Config{Tx: h.db.WithWorkspace, Locators: idn, Data: km, Grant: km,
		GID: make([]byte, 32), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	wsp := h.cfg.Workspace
	doc, err := hub.Keyset(ctx, wsp)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := grant.DecodeKeyset(doc)
	if err != nil {
		t.Fatal(err)
	}
	g := &gateway{cfg: h.cfg, st: h.db, log: slog.New(slog.DiscardHandler), keys: km, audit: h.alog, clock: clock, hub: hub}
	clock.Advance(keys.RotateEvery[keywrap.PurposeGrantSign] + time.Hour)
	if err := g.rotateDueSigningKeys(ctx, wsp); err != nil {
		t.Fatal(err)
	}
	var stored []store.BrokerKeyset
	if err := h.db.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		stored, err = q.KeysetLatest(ctx, string(wsp))
		return err
	}); err != nil || len(stored) != 1 {
		t.Fatalf("%d keysets, %v", len(stored), err)
	}
	ks, err := grant.VerifyKeyset(stored[0].Document, pinned, clock.Now())
	if err != nil {
		t.Fatalf("the stored keyset doesn't bring the new key to a broker that has the one before: %v", err)
	}
	if k, err := km.Current(ctx, wsp, keywrap.PurposeGrantSign); err != nil || ks.Keys[0].Kid != k.ID {
		t.Errorf("it brings %s, %v; want the key that signs now", ks.Keys[0].Kid, err)
	}
}

// The gateway started with a clock that was 40 days ahead, so the grant key was due and changed. Once the clock is right the
// new key begins in the future, and no broker takes a grant of it before. The key before signs until then.
func TestGrantsAfterAClockThatWasAhead(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	ctx := context.Background()
	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	clock := fakes.NewClock(time.Now())
	km := keys.New(h.db, keys.Envelope(h.kr, h.db), keys.WithClock(clock.Now))
	wsp := h.cfg.Workspace
	signs := func() string {
		t.Helper()
		s, err := grantSigner{km: km, home: wsp}.GrantSigner(ctx, wsp, core.Principal{Workspace: wsp})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Sign(ctx, []byte("a grant")); err != nil {
			t.Fatal(err)
		}
		return s.KeyID()
	}
	first := signs()
	const ahead = 40 * 24 * time.Hour
	clock.Advance(ahead)
	r, err := km.RotateSigning(ctx, wsp, keywrap.PurposeGrantSign, keys.RotateSigningOptions{IfDue: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := signs(); got != r.New.ID {
		t.Fatalf("%s signs after the change, want the new key", got)
	}
	clock.Advance(-ahead)
	if got := signs(); got != first {
		t.Errorf("%s signs with the right clock; it begins in 40 days", got)
	}
	clock.Advance(ahead + time.Second)
	if got := signs(); got != r.New.ID {
		t.Errorf("%s signs once the new key has begun", got)
	}
}

// The gateway is stopped while its host rotates the grant key, and starts again after the overlap: the key before can't sign
// any more then. So the command itself stores the keyset of each change, and a broker follows them one after the other.
func TestRotationOnTheHostStoresTheKeyset(t *testing.T) {
	h := rotationHost(t)
	has := pinnedKeyset(t, h)
	for range 2 {
		cli(t, "keys", "rotate-signing", "--purpose", "grant-sign")
	}
	if n := follow(t, h, has); n != 2 {
		t.Errorf("%d keysets stored by two changes", n)
	}
}

// A gateway from before broke off between the change of the key and its keyset. The next change stores that one first: afterwards
// no key is left that could bring the key between to the brokers.
func TestAKeysetLeftOutIsStoredBeforeTheNextChange(t *testing.T) {
	h := rotationHost(t)
	has := pinnedKeyset(t, h)
	if _, err := h.km.RotateSigning(context.Background(), h.cfg.Workspace, keywrap.PurposeGrantSign, keys.RotateSigningOptions{}); err != nil {
		t.Fatal(err)
	}
	cli(t, "keys", "rotate-signing", "--purpose", "grant-sign")
	follow(t, h, has)
}

// Whatever fails in a change of the grant key, the key is changed and brought to the brokers, or nothing happened.
func TestAChangeThatBreaksOffChangesNothing(t *testing.T) {
	broken := errors.New("broken off")
	for name, change := range map[string]func(t *testing.T, h *host) error{
		"after the change": func(t *testing.T, h *host) error {
			return tunnelhub.GrantKeyChange{Tx: h.db.WithWorkspace, Grant: h.km, Now: time.Now}.Do(context.Background(), h.cfg.Workspace,
				func(ctx context.Context) error {
					if err := rotateGrantKey(ctx, h); err != nil {
						t.Fatal(err)
					}
					return broken
				})
		},
		"at the signature of the new keyset": func(t *testing.T, h *host) error {
			changed := false
			signer := grantKeys{GrantKeys: h.km, sign: func() error {
				if !changed {
					t.Error("a keyset was signed before the change")
				}
				return broken
			}}
			return tunnelhub.GrantKeyChange{Tx: h.db.WithWorkspace, Grant: signer, Now: time.Now}.Do(context.Background(), h.cfg.Workspace,
				func(ctx context.Context) error {
					changed = true
					return rotateGrantKey(ctx, h)
				})
		},
		"at the audit entry": func(t *testing.T, h *host) error {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			asked := 0
			var out, stderr bytes.Buffer
			err := cmdKeysRotateSigning(ctx, []string{"--purpose", "grant-sign"}, func() time.Time {
				if asked++; asked == 2 { // the first is for the keyset before the change
					cancel()
				}
				return time.Now()
			}, &out, &stderr)
			if err == nil || !strings.Contains(err.Error(), "the audit entry failed") {
				t.Fatalf("%v; want the audit entry to fail", err)
			}
			if out.Len() > 0 {
				t.Errorf("the command says %q", out.String())
			}
			return broken
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := rotationHost(t)
			ctx, wsp := context.Background(), h.cfg.Workspace
			has := pinnedKeyset(t, h)
			before, err := h.km.Current(ctx, wsp, keywrap.PurposeGrantSign)
			if err != nil {
				t.Fatal(err)
			}
			entries := unsequencedAudit(t, h)
			if err := change(t, h); !errors.Is(err, broken) {
				t.Fatal(err)
			}
			if n := follow(t, h, has); n != 0 {
				t.Errorf("%d keysets stored", n)
			}
			if k, err := h.km.Current(ctx, wsp, keywrap.PurposeGrantSign); err != nil || k.ID != before.ID {
				t.Errorf("%s is active, %v; want %s", k.ID, err, before.ID)
			}
			if n := unsequencedAudit(t, h) - entries; n != 0 {
				t.Errorf("%d audit entries", n)
			}
			cli(t, "keys", "rotate-signing", "--purpose", "grant-sign")
			if n := follow(t, h, has); n != 1 {
				t.Errorf("%d keysets stored by the next change", n)
			}
		})
	}
}

// A gateway reads the keys for a keyset, and before it goes on another one changes the grant key. What it read must not be
// stored after the newer keyset: brokers would go back to the key before.
func TestKeysReadBeforeAChangeAreNotStoredAfterIt(t *testing.T) {
	h := rotationHost(t)
	ctx, wsp := context.Background(), h.cfg.Workspace
	has := pinnedKeyset(t, h)
	idn, err := openIdentity(ctx, h.db, os.Getenv("KELSO_IDENTITY_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer idn.Close()
	reads := 0
	slow := grantKeys{GrantKeys: h.km, read: func() {
		if reads++; reads == 1 {
			cli(t, "keys", "rotate-signing", "--purpose", "grant-sign")
		}
	}}
	hub, err := tunnelhub.New(tunnelhub.Config{Tx: h.db.WithWorkspace, Locators: idn, Data: h.km, Grant: slow,
		GID: make([]byte, 32), Clock: core.SystemClock{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Keyset(ctx, wsp); err != nil {
		t.Fatal(err)
	}
	if reads == 0 {
		t.Fatal("the keys weren't read")
	}
	if n := follow(t, h, has); n != 1 {
		t.Errorf("%d keysets stored by one change", n)
	}
}

// grantKeys are the gateway's, with a signature that fails, or something that happens between a read and its use.
type grantKeys struct {
	tunnelhub.GrantKeys
	sign func() error
	read func()
}

func (g grantKeys) SignWith(ctx context.Context, wsp core.WorkspaceID, p keywrap.Purpose, version uint32, message []byte) ([]byte, keys.Key, error) {
	if g.sign != nil {
		if err := g.sign(); err != nil {
			return nil, keys.Key{}, err
		}
	}
	return g.GrantKeys.SignWith(ctx, wsp, p, version, message)
}

func (g grantKeys) Verifiers(ctx context.Context, wsp core.WorkspaceID, p keywrap.Purpose) ([]keys.Key, error) {
	ks, err := g.GrantKeys.Verifiers(ctx, wsp, p)
	if g.read != nil {
		g.read()
	}
	return ks, err
}

func rotateGrantKey(ctx context.Context, h *host) error {
	_, err := h.km.RotateSigning(ctx, h.cfg.Workspace, keywrap.PurposeGrantSign, keys.RotateSigningOptions{})
	return err
}

// The host command runs while the gateway changes keys and hands out keysets.
func TestTheHostAndTheGatewayChangeTheGrantKeyAtOnce(t *testing.T) {
	h := rotationHost(t)
	ctx, wsp := context.Background(), h.cfg.Workspace
	has := pinnedKeyset(t, h)
	idn, err := openIdentity(ctx, h.db, os.Getenv("KELSO_IDENTITY_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer idn.Close()
	hub, err := tunnelhub.New(tunnelhub.Config{Tx: h.db.WithWorkspace, Locators: idn, Data: h.km, Grant: h.km,
		GID: make([]byte, 32), Clock: core.SystemClock{}})
	if err != nil {
		t.Fatal(err)
	}
	const each = 4
	done := make(chan error)
	go func() {
		done <- func() error {
			for range each {
				var out, stderr bytes.Buffer
				if err := run(ctx, []string{"keys", "rotate-signing", "--purpose", "grant-sign"}, &out, &stderr); err != nil {
					return err
				}
			}
			return nil
		}()
	}()
	go func() {
		done <- func() error {
			for range each {
				if err := (tunnelhub.GrantKeyChange{Tx: h.db.WithWorkspace, Grant: h.km, Now: time.Now}).Do(ctx, wsp, func(ctx context.Context) error {
					_, err := h.km.RotateSigning(ctx, wsp, keywrap.PurposeGrantSign, keys.RotateSigningOptions{})
					return err
				}); err != nil {
					return err
				}
			}
			return nil
		}()
	}()
	for range 2 {
		go func() {
			done <- func() error {
				for range 10 * each {
					if _, err := hub.Keyset(ctx, wsp); err != nil {
						return err
					}
				}
				return nil
			}()
		}()
	}
	var errs []error
	for range 4 {
		errs = append(errs, <-done)
	}
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	if n := follow(t, h, has); n != 2*each {
		t.Errorf("%d keysets stored by %d changes", n, 2*each)
	}
}

// pinnedKeyset is the keyset that a broker has which joined now.
func pinnedKeyset(t *testing.T, h *host) grant.Keyset {
	t.Helper()
	ctx, wsp := context.Background(), h.cfg.Workspace
	if err := (tunnelhub.GrantKeyChange{Tx: h.db.WithWorkspace, Grant: h.km, Now: time.Now}).Do(ctx, wsp, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var stored []store.BrokerKeyset
	if err := h.db.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		stored, err = q.KeysetLatest(ctx, string(wsp))
		return err
	}); err != nil || len(stored) != 1 {
		t.Fatalf("%d keysets, %v", len(stored), err)
	}
	ks, err := grant.DecodeKeyset(stored[0].Document)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// follow takes the stored keysets one after the other, as a broker that has one does, up to the key that signs now. It returns how
// many there were.
func follow(t *testing.T, h *host, has grant.Keyset) int {
	t.Helper()
	ctx, wsp := context.Background(), h.cfg.Workspace
	var docs [][]byte
	if err := h.db.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		docs, err = q.KeysetsAfter(ctx, string(wsp), int64(has.Seq))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, d := range docs {
		var err error
		if has, err = grant.VerifyKeyset(d, has, time.Now()); err != nil {
			t.Fatalf("a broker can't follow the change: %v", err)
		}
	}
	if k, err := h.km.Current(ctx, wsp, keywrap.PurposeGrantSign); err != nil || has.Keys[0].Kid != k.ID {
		t.Errorf("the broker's newest key is %s, %v; want the one that signs now", has.Keys[0].Kid, err)
	}
	return len(docs)
}

// A grant key made while the clock was ahead begins later. Retiring it now would end it before it begins, and brokers that
// took it have a keyset with a later date than any new one. So the change is refused, and nothing changes; taking the
// keys back still works, since every broker joins again after it.
func TestNoRotationOfAGrantKeyThatBeginsLater(t *testing.T) {
	h := rotationHost(t)
	ctx, wsp := context.Background(), h.cfg.Workspace
	ahead := keys.New(h.db, keys.Envelope(h.kr, h.db), keys.WithClock(func() time.Time { return time.Now().Add(40 * 24 * time.Hour) }))
	r, err := ahead.RotateSigning(ctx, wsp, keywrap.PurposeGrantSign, keys.RotateSigningOptions{IfDue: true})
	if err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	err = run(ctx, []string{"keys", "rotate-signing", "--purpose", "grant-sign"}, &out, &stderr)
	if err == nil || !strings.Contains(err.Error(), r.New.NotBefore.UTC().Format(time.RFC3339)) || !strings.Contains(err.Error(), "clock first") ||
		!strings.Contains(err.Error(), "--revoke-previous") {
		t.Fatalf("the change of a key that begins in 40 days: %v; want a refusal with the date and the way out", err)
	}
	if k, err := h.km.Current(ctx, wsp, keywrap.PurposeGrantSign); err != nil || k.ID != r.New.ID {
		t.Errorf("after the refusal %s is active, %v; want %s still", k.ID, err, r.New.ID)
	}
	pinnedKeyset(t, h) // it can still be made

	cli(t, "keys", "rotate-signing", "--purpose", "grant-sign", "--revoke-previous")
	k, err := h.km.Signer(ctx, wsp, keywrap.PurposeGrantSign)
	if err != nil || k.ID == r.New.ID || k.NotBefore.After(time.Now()) {
		t.Errorf("after --revoke-previous %+v signs, %v", k, err)
	}
}

// rotationHost is an initialized gateway's host, for the commands that cli runs.
func rotationHost(t *testing.T) *host {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	h, err := openHost(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.close)
	return h
}

// unsequencedAudit counts the workspace's audit entries no sequencer has run over yet: in these tests, every entry
// written since init.
func unsequencedAudit(t *testing.T, h *host) int64 {
	t.Helper()
	var n int64
	if err := h.db.WithWorkspace(context.Background(), h.cfg.Workspace, func(q *store.Queries) (err error) {
		n, err = q.CountUnsequencedAuditEntries(context.Background(), string(h.cfg.Workspace))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return n
}
