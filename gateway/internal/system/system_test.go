package system_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/system"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/tlog"
)

const origin = "https://gw.test"

func keyring(t *testing.T) *localfile.Keyring {
	t.Helper()
	p := filepath.Join(t.TempDir(), "keys", "keyring.json")
	if err := localfile.Create(p); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func spki(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func TestInitCreatesTheIdentityOnce(t *testing.T) {
	ctx := context.Background()
	kr := keyring(t)
	pub, created, err := system.InitIdentity(ctx, kr)
	if err != nil || !created {
		t.Fatalf("%v %v", created, err)
	}
	again, created, err := system.InitIdentity(ctx, kr)
	if err != nil || created || !again.Equal(pub) {
		t.Fatal("init replaced the identity key")
	}
}

func TestServeWithoutInitIsRefused(t *testing.T) {
	_, err := system.LoadIdentity(context.Background(), keyring(t), system.FileChain{Path: filepath.Join(t.TempDir(), "chain.json")}, origin, nil)
	if !errors.Is(err, system.ErrNoIdentity) {
		t.Fatalf("%v", err)
	}
}

func TestBindingAndRotationVerifyForAPinningClient(t *testing.T) {
	ctx := context.Background()
	kr := keyring(t)
	clock := fakes.NewClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	chain := system.FileChain{Path: filepath.Join(t.TempDir(), "chain.json")}
	first, _, err := system.InitIdentity(ctx, kr)
	if err != nil {
		t.Fatal(err)
	}
	id, err := system.LoadIdentity(ctx, kr, chain, origin, clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := id.Bind(ctx, [][]byte{spki("current"), spki("next"), spki("current")}); err != nil {
		t.Fatal(err)
	}
	verify := func(pinned []byte, presented []byte) error {
		d, err := id.WellKnown().Decode()
		if err != nil {
			return err
		}
		_, err = d.Verify(pinned, origin, presented, clock.Now())
		return err
	}
	gid := gatewayid.GID(first)
	if err := verify(gid, spki("next")); err != nil {
		t.Fatalf("next key: %v", err)
	}
	if err := verify(gid, spki("other")); !gatewayid.IsBindingError(err) {
		t.Fatalf("unlisted key: %v", err)
	}
	// Binding refresh: unchanged within a day, re-signed after.
	b1 := id.WellKnown().TLSBinding
	clock.Advance(time.Hour)
	_ = id.Bind(ctx, [][]byte{spki("next"), spki("current")})
	if id.WellKnown().TLSBinding != b1 {
		t.Fatal("re-signed an unchanged binding early")
	}
	clock.Advance(system.RefreshAfter)
	_ = id.Bind(ctx, [][]byte{spki("current")})
	if id.WellKnown().TLSBinding == b1 {
		t.Fatal("binding not refreshed")
	}
	// Signed while the clock was ahead: once the clock is right, a client wouldn't take it until that date.
	const ahead = 40 * 24 * time.Hour
	clock.Advance(ahead)
	_ = id.Bind(ctx, [][]byte{spki("current")})
	clock.Advance(-ahead)
	if err := id.Bind(ctx, [][]byte{spki("current")}); err != nil {
		t.Fatal(err)
	}
	if err := verify(gid, spki("current")); err != nil {
		t.Fatalf("after the clock was put right: %v", err)
	}
	// Rotation: a client pinning the first key follows the chain to the new one.
	next, err := system.RotateIdentity(ctx, kr, chain, clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	id2, err := system.LoadIdentity(ctx, kr, chain, origin, clock)
	if err != nil {
		t.Fatal(err)
	}
	if !id2.Pub().Equal(next) {
		t.Fatal("the new key is not current")
	}
	if err := id2.Bind(ctx, [][]byte{spki("current")}); err != nil {
		t.Fatal(err)
	}
	d, err := id2.WellKnown().Decode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Verify(gid, origin, spki("current"), clock.Now()); err != nil {
		t.Fatalf("chain from the first key: %v", err)
	}
	// A second rotation extends the chain.
	if _, err := system.RotateIdentity(ctx, kr, chain, clock.Now()); err != nil {
		t.Fatal(err)
	}
	id3, err := system.LoadIdentity(ctx, kr, chain, origin, clock)
	if err != nil {
		t.Fatal(err)
	}
	_ = id3.Bind(ctx, [][]byte{spki("current")})
	if d, err = id3.WellKnown().Decode(); err != nil || len(d.IdentityChain) != 2 {
		t.Fatalf("chain %v", err)
	}
	if _, err := d.Verify(gid, origin, spki("current"), clock.Now()); err != nil {
		t.Fatalf("two rotations: %v", err)
	}
}

func TestBoundKeysRoundTrip(t *testing.T) {
	k := system.BoundKeys{Path: filepath.Join(t.TempDir(), "tls-keys.json")}
	if got, err := k.Load(); err != nil || got != nil {
		t.Fatalf("%v %v", got, err)
	}
	if err := k.Save([][]byte{spki("a"), spki("b")}); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Load(); err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if err := k.Save([][]byte{{1, 2}}); err == nil {
		t.Fatal("a short hash was saved")
	}
}

type logKeys []tlog.KeyPin

func (l logKeys) PinnedKeys(context.Context, core.WorkspaceID) ([]tlog.KeyPin, error) { return l, nil }
func (l logKeys) Origin(wsp core.WorkspaceID) string                                  { return "gw.test/" + string(wsp) }

func TestDiscoveryServesRotatedLogKeysWithTheirCheckpoint(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	wsp := core.WorkspaceID(res.WorkspaceID)
	if err := st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		for _, size := range []int64{3, 7} {
			if _, err := q.InsertAuditCheckpoint(ctx, store.InsertAuditCheckpointParams{WorkspaceID: string(wsp),
				ID: ids.New(ids.PrefixCheckpoint), TreeSize: size, RootHash: []byte{0},
				SignedNote: "note-" + string(rune('0'+size)), CreatedAt: time.Now()}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	kr := keyring(t)
	if _, _, err := system.InitIdentity(ctx, kr); err != nil {
		t.Fatal(err)
	}
	id, err := system.LoadIdentity(ctx, kr, system.FileChain{Path: filepath.Join(t.TempDir(), "c.json")}, origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	src, err := system.NewDiscovery(system.DiscoveryConfig{Identity: id, Tx: st.WithWorkspace, Issuer: origin, Version: "1.0.0",
		Log: logKeys{{VKey: "k1", From: 1, Until: 6}, {VKey: "k2", From: 7}, {VKey: "k3", From: 5}}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := src.Discovery(ctx, wsp)
	if err != nil {
		t.Fatal(err)
	}
	if d.McpRevision != system.MCPRevision || d.AuditOrigin != "gw.test/"+string(wsp) || d.GatewayIdentityPub == nil || d.TlsBinding != nil {
		t.Fatalf("%+v", d)
	}
	if d.History == nil || *d.History == "" || d.Features == nil || !slices.Equal(*d.Features, []string{"managed_workspaces", "connect_sessions", "user_assertion_v1"}) {
		t.Fatal("discovery does not name its history and exactly the managed features it serves")
	}
	keys := *d.PublicKeys.AuditLog
	if keys[0].Checkpoint != nil || *keys[0].Until != 6 || keys[1].Checkpoint == nil || *keys[1].Checkpoint != "note-7" ||
		keys[2].Checkpoint != nil {
		t.Fatalf("%+v", keys)
	}
	// The identity key vouches for exactly these keys, for this gateway, and signs once per key set.
	stmt, err := base64.RawURLEncoding.DecodeString(*d.AuditKeysStatement)
	if err != nil {
		t.Fatal(err)
	}
	a, err := gatewayid.VerifyAuditKeys(id.GID(), stmt, origin)
	if err != nil || a.Log != d.AuditOrigin || len(a.Keys) != 3 || a.Keys[0] != (gatewayid.AuditKey{VKey: "k1", From: 1, Until: 6}) {
		t.Fatalf("%+v %v", a, err)
	}
	again, err := src.Discovery(ctx, wsp)
	if err != nil || *again.History != *d.History || *again.AuditKeysStatement != *d.AuditKeysStatement {
		t.Fatalf("re-signed per request: %v", err)
	}
}
