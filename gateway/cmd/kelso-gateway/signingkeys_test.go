package main

import (
	"bytes"
	"context"
	"log/slog"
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
	for _, want := range []string{"token-sign: revoked", "grant-sign: revoked", "log-sign: new key", "staged", "kelso-broker trust revoke-key"} {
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
