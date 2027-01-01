package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/pool"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
)

func TestStagedCredentialCannotBeUsedBeforeActivation(t *testing.T) {
	s, _, _ := managed(t)
	ctx := context.Background()
	if err := s.Update(func(tx *store.Tx) error {
		r, _, err := tx.Record(con1)
		if err != nil {
			return err
		}
		r.Scope = brokerlocal.ScopePersonal
		r.Owner = "usr_a"
		return tx.PutRecord(r)
	}); err != nil {
		t.Fatal(err)
	}
	secret := canary.New("staged")
	var out store.StageOutcome
	binding := store.StageBinding{Session: "cse_test", Connection: con1, Slot: "default", Owner: "usr_a"}
	err := s.Update(func(tx *store.Tx) error {
		var err error
		out, err = tx.BeginStage(binding, time.Now().Add(time.Minute).UnixMilli())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal(ctx, store.Credential{Connection: con1, Slot: "default", Kind: store.KindOAuth2, Secret: store.NewSecret([]byte(secret)), Generation: out.Generation}, 1)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Update(func(tx *store.Tx) error {
		var err error
		out, err = tx.PutStaged(binding, out.Generation, sealed, time.Now().Add(time.Minute).UnixMilli(), store.StageAccount{Connector: "github", ID: "1"}, func(_ *store.Tx, r brokerlocal.ConnectionRecord, _ bool) (brokerlocal.ConnectionRecord, error) {
			return r, nil
		})
		return err
	})
	if err != nil || out.Status != "staged" {
		t.Fatalf("stage: %v %v", out, err)
	}
	gone(t, s, con1)
	if err := s.View(func(tx *store.Tx) error {
		if len(tx.Credentials(con1)) != 0 {
			t.Fatal("stage appeared in credential metadata")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	err = s.Update(func(tx *store.Tx) error {
		var err error
		out, err = tx.EndStage(out.Session, out.Generation, "cancelled")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.StagedCredential(ctx, out.Session, out.Generation); !errors.Is(err, store.ErrRetired) {
		t.Fatalf("dropped: %v", err)
	}
}

func TestStagingActivationAndDropAreOrderedByCommit(t *testing.T) {
	for _, first := range []string{"activate", "drop"} {
		t.Run(first, func(t *testing.T) {
			s, _, dir := managed(t)
			if err := s.Update(func(tx *store.Tx) error {
				r, _, err := tx.Record(con1)
				if err != nil {
					return err
				}
				r.Scope = brokerlocal.ScopePersonal
				r.Owner = "usr_a"
				return tx.PutRecord(r)
			}); err != nil {
				t.Fatal(err)
			}
			binding := store.StageBinding{Session: "cse_race", Connection: con1, Slot: "default", Owner: "usr_a"}
			deadline := time.Now().Add(time.Minute).UnixMilli()
			var out store.StageOutcome
			if err := s.Update(func(tx *store.Tx) error { var err error; out, err = tx.BeginStage(binding, deadline); return err }); err != nil {
				t.Fatal(err)
			}
			generation := out.Generation
			policy := func(_ *store.Tx, r brokerlocal.ConnectionRecord, _ bool) (brokerlocal.ConnectionRecord, error) {
				return r, nil
			}
			sealed, err := s.Seal(context.Background(), store.Credential{Connection: con1, Slot: "default", Kind: store.KindOAuth2, Secret: store.NewSecret([]byte(canary.New("ordered"))), Generation: generation}, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *store.Tx) error {
				var err error
				out, err = tx.PutStaged(binding, generation, sealed, deadline, store.StageAccount{Connector: "github", ID: "1"}, policy)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			activate := func() {
				t.Helper()
				if err := s.Update(func(tx *store.Tx) error {
					var err error
					out, err = tx.ActivateStaged(binding, generation, sealed, 0, false, policy)
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			drop := func() {
				t.Helper()
				if err := s.Update(func(tx *store.Tx) error { var err error; out, err = tx.DropStage(binding, generation); return err }); err != nil {
					t.Fatal(err)
				}
			}
			if first == "activate" {
				activate()
				drop()
			} else {
				drop()
				activate()
			}
			want := "activated"
			if first == "drop" {
				want = "dropped"
			}
			if out.Status != want {
				t.Fatalf("got %s, want %s", out.Status, want)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			// Reopen the real store, rather than only testing the in-memory result of the transaction.
			reopened, err := openManaged(t, dir, keyring(t, dir))
			if err != nil {
				t.Fatal(err)
			}
			if err := reopened.View(func(tx *store.Tx) error {
				got, ok, err := tx.StageOutcome(binding.Session)
				if err == nil && (!ok || got.Status != want || got.Generation != generation) {
					t.Fatalf("lost outcome: %+v", got)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStageOutcomesSurviveLargeBatchAndRestart(t *testing.T) {
	s, _, dir := managed(t)
	deadline := time.Now().Add(time.Hour).UnixMilli()
	if err := s.Update(func(tx *store.Tx) error {
		for i := range 100000 {
			binding := store.StageBinding{Session: fmt.Sprintf("cse_%026d", i), Connection: con1, Slot: "default", Owner: "usr_a"}
			out, err := tx.BeginStage(binding, deadline)
			if err != nil {
				return err
			}
			if _, err := tx.DropStage(binding, out.Generation); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("100,000 retired session outcomes: %d bytes on disk (%.1f bytes/session)", stat.Size(), float64(stat.Size())/100000)
	reopened, err := openManaged(t, dir, keyring(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.View(func(tx *store.Tx) error {
		for _, i := range []int{0, 50000, 99999} {
			out, ok, err := tx.StageOutcome(fmt.Sprintf("cse_%026d", i))
			if err != nil {
				return err
			}
			if !ok || out.Generation != uint64(i+1) || out.Status != "dropped" {
				t.Fatalf("lost outcome: %+v", out)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

type stagedWorld struct {
	s     *store.Store
	clock *testkit.Clock
	dir   string
	keys  *faultyKeys
}

func stagingWorld(t *testing.T) stagedWorld {
	t.Helper()
	dir := t.TempDir()
	clock := testkit.NewClock(time.Time{})
	keys := &faultyKeys{Keyring: keyring(t, dir)}
	s, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Update(func(tx *store.Tx) error {
		for _, id := range []string{con1, con2} {
			r := record(id)
			r.Scope = brokerlocal.ScopePersonal
			r.Owner = "usr_a"
			if err := tx.PutRecord(r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return stagedWorld{s: s, clock: clock, dir: dir, keys: keys}
}
func allowStage(_ *store.Tx, r brokerlocal.ConnectionRecord, _ bool) (brokerlocal.ConnectionRecord, error) {
	return r, nil
}
func (w stagedWorld) begin(t *testing.T, session, con string) (store.StageBinding, uint64, *store.SealedCredential) {
	t.Helper()
	binding := store.StageBinding{Session: session, Connection: con, Slot: "default", Owner: "usr_a"}
	var out store.StageOutcome
	if err := w.s.Update(func(tx *store.Tx) error {
		var err error
		out, err = tx.BeginStage(binding, w.clock.Now().Add(10*time.Minute).UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sealed, err := w.s.Seal(context.Background(), store.Credential{Connection: con, Slot: "default", Kind: store.KindOAuth2, Secret: store.NewSecret([]byte(canary.New(session))), Generation: out.Generation}, 1)
	if err != nil {
		t.Fatal(err)
	}
	return binding, out.Generation, sealed
}
func (w stagedWorld) stage(t *testing.T, b store.StageBinding, n uint64, sc *store.SealedCredential) store.StageOutcome {
	t.Helper()
	var out store.StageOutcome
	if err := w.s.Update(func(tx *store.Tx) error {
		var err error
		out, err = tx.PutStaged(b, n, sc, w.clock.Now().Add(5*time.Minute).UnixMilli(), store.StageAccount{Connector: "github", ID: "1"}, allowStage)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}
func (w stagedWorld) activate(t *testing.T, b store.StageBinding, n uint64, sc *store.SealedCredential) store.StageOutcome {
	t.Helper()
	var out store.StageOutcome
	if err := w.s.Update(func(tx *store.Tx) error {
		var err error
		out, err = tx.ActivateStaged(b, n, sc, 0, false, allowStage)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}
func TestStagingDeadlineWinsAtCommit(t *testing.T) {
	for _, expireFirst := range []bool{false, true} {
		t.Run(fmt.Sprint(expireFirst), func(t *testing.T) {
			w := stagingWorld(t)
			b, n, sc := w.begin(t, "cse_expiry", con1)
			w.stage(t, b, n, sc)
			if expireFirst {
				w.clock.Advance(5 * time.Minute)
			}
			out := w.activate(t, b, n, sc)
			want := "activated"
			if expireFirst {
				want = "expired"
			}
			if out.Status != want {
				t.Fatalf("got %+v", out)
			}
			w.clock.Advance(5 * time.Minute)
			if err := w.s.Update((*store.Tx).ExpireStages); err != nil {
				t.Fatal(err)
			}
			if !expireFirst {
				opens(t, w.s, con1, canary.New(b.Session))
			} else {
				gone(t, w.s, con1)
			}
		})
	}
}
func TestDestructionAndLateStageCannotRestoreAnAttempt(t *testing.T) {
	for _, stageFirst := range []bool{false, true} {
		t.Run(fmt.Sprint(stageFirst), func(t *testing.T) {
			w := stagingWorld(t)
			b, n, sc := w.begin(t, "cse_destroy", con1)
			if stageFirst {
				w.stage(t, b, n, sc)
			}
			if err := destroy(w.s, con1, n); err != nil {
				t.Fatal(err)
			}
			out := w.stage(t, b, n, sc)
			if stageFirst {
				if out.Status != "staged" {
					t.Fatalf("lost first stage receipt: %+v", out)
				}
			} else if out.Status != "dropped" || out.Code != "access_ended" {
				t.Fatalf("late stage: %+v", out)
			}
			out = w.activate(t, b, n, sc)
			if out.Status != "dropped" {
				t.Fatalf("late activate: %+v", out)
			}
			gone(t, w.s, con1)
		})
	}
}
func TestStageAndActivateRecheckTheAccountOwner(t *testing.T) {
	for _, when := range []string{"stage", "activate"} {
		t.Run(when, func(t *testing.T) {
			w := stagingWorld(t)
			b, n, sc := w.begin(t, "cse_owner", con1)
			if when == "activate" {
				w.stage(t, b, n, sc)
			}
			if err := w.s.Update(func(tx *store.Tx) error {
				r, _, err := tx.Record(con2)
				if err != nil {
					return err
				}
				r.Owner = "usr_other"
				r.Account = "1"
				if err := tx.PutRecord(r); err != nil {
					return err
				}
				return tx.IndexAccount("github", "1", con2)
			}); err != nil {
				t.Fatal(err)
			}
			if err := signIn(w.s, con2, generation(t, w.s), canary.New("other")); err != nil {
				t.Fatal(err)
			}
			var out store.StageOutcome
			if when == "stage" {
				out = w.stage(t, b, n, sc)
			} else {
				out = w.activate(t, b, n, sc)
			}
			if out.Code != "already_connected" {
				t.Fatalf("ownership: %+v", out)
			}
			gone(t, w.s, con1)
			opens(t, w.s, con2, canary.New("other"))
		})
	}
}

func TestReconnectKeepsTheOldCredentialUntilActivation(t *testing.T) {
	w := stagingWorld(t)
	old := generation(t, w.s)
	if err := signIn(w.s, con1, old, canary.New("old_live")); err != nil {
		t.Fatal(err)
	}
	b, n, _ := w.begin(t, "cse_reconnect", con1)
	sc, err := w.s.Seal(context.Background(), store.Credential{Connection: con1, Slot: "default", Kind: store.KindOAuth2, Secret: store.NewSecret([]byte(canary.New("new_live"))), Generation: n}, 2)
	if err != nil {
		t.Fatal(err)
	}
	out := w.stage(t, b, n, sc)
	if out.Status != "staged" {
		t.Fatalf("stage: %+v", out)
	}
	opens(t, w.s, con1, canary.New("old_live"))
	if err := w.s.Update(func(tx *store.Tx) error {
		var err error
		out, err = tx.ActivateStaged(b, n, sc, 1, true, allowStage)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out.Status != "activated" || !out.Reconnected {
		t.Fatalf("activate: %+v", out)
	}
	opens(t, w.s, con1, canary.New("new_live"))
	if err := destroy(w.s, con1, n); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Update(func(tx *store.Tx) error {
		var err error
		out, err = tx.ActivateStaged(b, n, sc, 1, true, allowStage)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out.Status != "activated" || !out.AccessEnded {
		t.Fatalf("lost first activation after destruction: %+v", out)
	}
	gone(t, w.s, con1)
}
func TestNewerStagePermanentlySupersedesTheSameSlot(t *testing.T) {
	for _, newerFirst := range []bool{false, true} {
		t.Run(fmt.Sprint(newerFirst), func(t *testing.T) {
			w := stagingWorld(t)
			old, on, osc := w.begin(t, "cse_older", con1)
			newer, nn, nsc := w.begin(t, "cse_newer", con1)
			if !newerFirst {
				w.stage(t, old, on, osc)
			}
			if out := w.stage(t, newer, nn, nsc); out.Status != "staged" {
				t.Fatalf("newer stage: %+v", out)
			}
			if newerFirst {
				out := w.stage(t, old, on, osc)
				if out.Code != "superseded" {
					t.Fatalf("late older: %+v", out)
				}
			}
			if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(newer, nn); return err }); err != nil {
				t.Fatal(err)
			}
			if out := w.activate(t, old, on, osc); out.Status != "dropped" || out.Code != "superseded" {
				t.Fatalf("older returned after cancellation: %+v", out)
			}
		})
	}
}

func TestPoolStagingDecisions(t *testing.T) {
	pool.RunStaging(t, func(t *testing.T) pool.StagingTarget {
		w := stagingWorld(t)
		bindings := map[string]store.StageBinding{}
		sealed := map[string]*store.SealedCredential{}
		decisions := func(out store.StageOutcome) pool.StagingDecision {
			return pool.StagingDecision{Generation: out.Generation, Status: out.Status, Code: out.Code}
		}
		return pool.StagingTarget{
			Begin: func(session string) pool.StagingDecision {
				var out store.StageOutcome
				binding := store.StageBinding{Session: session, Connection: con1, Slot: "default", Owner: "usr_a"}
				if err := w.s.Update(func(tx *store.Tx) error {
					var err error
					out, err = tx.BeginStage(binding, testkit.Epoch.Add(10*time.Minute).UnixMilli())
					return err
				}); err != nil {
					t.Fatal(err)
				}
				bindings[session] = binding
				if sealed[session] == nil {
					sc, err := w.s.Seal(context.Background(), store.Credential{Connection: con1, Slot: "default", Kind: store.KindOAuth2, Secret: store.NewSecret([]byte(canary.New(session))), Generation: out.Generation}, 1)
					if err != nil {
						t.Fatal(err)
					}
					sealed[session] = sc
				}
				return decisions(out)
			},
			Stage: func(session string, n uint64) pool.StagingDecision {
				return decisions(w.stage(t, bindings[session], n, sealed[session]))
			},
			Activate: func(session string, n uint64) pool.StagingDecision {
				return decisions(w.activate(t, bindings[session], n, sealed[session]))
			},
			Drop: func(session string, n uint64) pool.StagingDecision {
				var out store.StageOutcome
				if err := w.s.Update(func(tx *store.Tx) error { var err error; out, err = tx.DropStage(bindings[session], n); return err }); err != nil {
					t.Fatal(err)
				}
				return decisions(out)
			},
			Destroy: func(n uint64) {
				if err := destroy(w.s, con1, n); err != nil {
					t.Fatal(err)
				}
			},
			Live: func() bool {
				_, err := w.s.Credential(context.Background(), con1, "default")
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					t.Fatal(err)
				}
				return err == nil
			},
			Advance: func(d time.Duration) { w.clock.Advance(d) },
			Restart: func() {
				if err := w.s.Close(); err != nil {
					t.Fatal(err)
				}
				var err error
				w.s, err = store.Open(context.Background(), store.Options{Path: filepath.Join(w.dir, "state.db"), KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
				if err != nil {
					t.Fatal(err)
				}
				reopened := w.s
				t.Cleanup(func() { _ = reopened.Close() })
			},
		}
	})
}

func TestStageReceiptContainsNoCredentialAndDoesNotReviveIt(t *testing.T) {
	w := stagingWorld(t)
	b, n, sc := w.begin(t, "cse_receipt", con1)
	w.stage(t, b, n, sc)
	if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(b, n); return err }); err != nil {
		t.Fatal(err)
	}
	out := w.stage(t, b, n, sc)
	if out.Status != "staged" {
		t.Fatalf("lost stage receipt: %+v", out)
	}
	bytes, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	canary.AssertAbsent(t, "stage receipt", bytes)
	if strings.Contains(string(bytes), "account") || strings.Contains(string(bytes), "scopes") {
		t.Fatal("receipt retained account metadata")
	}
	if _, err := w.s.StagedCredential(context.Background(), b.Session, n); !errors.Is(err, store.ErrRetired) {
		t.Fatalf("receipt revived a credential: %v", err)
	}
	if err := w.s.ExpireStaged(context.Background()); err != nil {
		t.Fatal(err)
	}
	bytes, err = os.ReadFile(filepath.Join(w.dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	canary.AssertAbsent(t, "store file", bytes)
}

func TestDropBeforeStageAndAnUnknownRestoredGenerationStayRetired(t *testing.T) {
	w := stagingWorld(t)
	b, n, sc := w.begin(t, "cse_drop_first", con1)
	if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(b, n); return err }); err != nil {
		t.Fatal(err)
	}
	if out := w.stage(t, b, n, sc); out.Status != "dropped" {
		t.Fatalf("late stage: %+v", out)
	}
	b.Session = "cse_lost_in_restore"
	if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(b, n+100); return err }); err != nil {
		t.Fatal(err)
	}
	if got := generation(t, w.s); got <= n+100 {
		t.Fatalf("reissued retired number %d", got)
	}
	if err := w.s.Update(func(tx *store.Tx) error {
		_, err := tx.DropStage(store.StageBinding{Session: "cse_far", Connection: con1, Slot: "default"}, n+(1<<32)+1000)
		return err
	}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("unbounded jump: %v", err)
	}
}
func TestStagedSecretsFollowKeyReplacementAndCannotSurviveDropping(t *testing.T) {
	w := stagingWorld(t)
	b, n, sc := w.begin(t, "cse_keys", con1)
	w.stage(t, b, n, sc)
	other := generation(t, w.s)
	if err := signIn(w.s, con2, other, canary.New("other_live")); err != nil {
		t.Fatal(err)
	}
	if err := destroy(w.s, con2, other); err != nil {
		t.Fatal(err)
	}
	got, err := w.s.StagedCredential(context.Background(), b.Session, n)
	if err != nil || string(got.SecretUnsent()) != canary.New(b.Session) {
		t.Fatalf("surviving stage was lost: %v", err)
	}
	backup := filepath.Join(w.dir, "before_drop.db")
	copyFile(t, filepath.Join(w.dir, "state.db"), backup)
	if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(b, n); return err }); err != nil {
		t.Fatal(err)
	}
	w.keys.destroy = true
	if err := w.s.DestroyRetired(context.Background()); err == nil {
		t.Fatal("key cleanup unexpectedly succeeded")
	}
	if _, err := w.s.StagedCredential(context.Background(), b.Session, n); !errors.Is(err, store.ErrRetired) {
		t.Fatalf("failed key cleanup revived the stage: %v", err)
	}
	if err := w.s.Close(); err != nil {
		t.Fatal(err)
	}
	w.keys.destroy = false
	reopened, err := store.Open(context.Background(), store.Options{Path: filepath.Join(w.dir, "state.db"), KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.DestroyRetired(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	old, err := store.Open(context.Background(), store.Options{Path: backup, KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
	if err == nil {
		defer old.Close()
		if _, err := old.StagedCredential(context.Background(), b.Session, n); err == nil {
			t.Fatal("old snapshot still decrypts dropped stage")
		}
	}
}

func TestTwoStagedSignInsKeepOneCanonicalConnection(t *testing.T) {
	for _, newerFirst := range []bool{false, true} {
		t.Run(fmt.Sprint(newerFirst), func(t *testing.T) {
			w := stagingWorld(t)
			old, on, osc := w.begin(t, "cse_first", con1)
			newer, nn, nsc := w.begin(t, "cse_second", con2)
			w.stage(t, old, on, osc)
			w.stage(t, newer, nn, nsc)
			activate := func(b store.StageBinding, n uint64) store.StageOutcome {
				t.Helper()
				out, err := w.s.ActivateStage(context.Background(), b, n, allowStage)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			canonical := con1
			if newerFirst {
				canonical = con2
				activate(newer, nn)
				if out := activate(old, on); out.Code != "superseded" {
					t.Fatalf("older activation: %+v", out)
				}
			} else {
				activate(old, on)
				if out := activate(newer, nn); !out.Reconnected || out.Connection != con1 {
					t.Fatalf("newer activation: %+v", out)
				}
			}
			got, err := w.s.Credential(context.Background(), canonical, "default")
			if err != nil || got.Generation != nn {
				t.Fatalf("canonical live generation: %d, %v", got.Generation, err)
			}
			other := con2
			if canonical == con2 {
				other = con1
			}
			gone(t, w.s, other)
		})
	}
}
func TestDestroyRetiresSameUserStagedAttemptsAcrossConnections(t *testing.T) {
	w := stagingWorld(t)
	b, n, sc := w.begin(t, "cse_live", con1)
	w.stage(t, b, n, sc)
	if _, err := w.s.ActivateStage(context.Background(), b, n, allowStage); err != nil {
		t.Fatal(err)
	}
	next, nn, nsc := w.begin(t, "cse_waiting", con2)
	w.stage(t, next, nn, nsc)
	if err := destroy(w.s, con1, nn); err != nil {
		t.Fatal(err)
	}
	out, err := w.s.ActivateStage(context.Background(), next, nn, allowStage)
	if err != nil || out.Code != "access_ended" {
		t.Fatalf("disconnect lost a staged sign-in: %+v %v", out, err)
	}
	gone(t, w.s, con1)
	gone(t, w.s, con2)
}

func TestStandaloneStoreDoesNotTakeStagingOrders(t *testing.T) {
	s, _ := open(t)
	err := s.Update(func(tx *store.Tx) error {
		_, err := tx.BeginStage(store.StageBinding{Session: "cse_standalone", Connection: con1, Slot: "default", Owner: "usr_a"}, time.Now().Add(time.Minute).UnixMilli())
		return err
	})
	if !errors.Is(err, store.ErrNotManaged) {
		t.Fatalf("standalone staging: %v", err)
	}
	if err := s.View(func(tx *store.Tx) error { _, _, err := tx.StageOutcome("cse_standalone"); return err }); !errors.Is(err, store.ErrNotManaged) {
		t.Fatalf("standalone outcome: %v", err)
	}
	if err := s.View(func(tx *store.Tx) error { _, _, err := tx.StageBinding("cse_standalone"); return err }); !errors.Is(err, store.ErrNotManaged) {
		t.Fatalf("standalone binding: %v", err)
	}
	if err := s.ExpireStaged(context.Background()); !errors.Is(err, store.ErrNotManaged) {
		t.Fatalf("standalone expiry: %v", err)
	}
}

func TestStageSurvivesRestartAtEveryKeyReplacementBoundary(t *testing.T) {
	for _, boundary := range []string{"rotate", "after_rotate", "wrap", "destroy", "after_destroy"} {
		t.Run(boundary, func(t *testing.T) {
			w := stagingWorld(t)
			b, n, sc := w.begin(t, "cse_boundary", con1)
			w.stage(t, b, n, sc)
			other := generation(t, w.s)
			if err := signIn(w.s, con2, other, canary.New("retire_other")); err != nil {
				t.Fatal(err)
			}
			switch boundary {
			case "rotate":
				w.keys.rotate = true
			case "after_rotate":
				w.keys.afterRotate = true
			case "wrap":
				w.keys.wrap = true
			case "destroy":
				w.keys.destroy = true
			case "after_destroy":
				w.keys.afterDestroy = true
			}
			if err := destroy(w.s, con2, other); err == nil {
				t.Fatal("injected key failure was ignored")
			}
			if err := w.s.Close(); err != nil {
				t.Fatal(err)
			}
			w.keys.rotate, w.keys.afterRotate, w.keys.wrap, w.keys.destroy, w.keys.afterDestroy = false, false, false, false, false
			reopened, err := store.Open(context.Background(), store.Options{Path: filepath.Join(w.dir, "state.db"), KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			got, err := reopened.StagedCredential(context.Background(), b.Session, n)
			if err != nil || string(got.SecretUnsent()) != canary.New(b.Session) {
				t.Fatalf("surviving stage: %v", err)
			}
			gone(t, reopened, con2)
		})
	}
}
func TestOldActivationReceiptReadsCurrentAccessAfterReplacement(t *testing.T) {
	w := stagingWorld(t)
	b, n, sc := w.begin(t, "cse_old_receipt", con1)
	w.stage(t, b, n, sc)
	if _, err := w.s.ActivateStage(context.Background(), b, n, allowStage); err != nil {
		t.Fatal(err)
	}
	next := generation(t, w.s)
	if err := signIn(w.s, con1, next, canary.New("replacement")); err != nil {
		t.Fatal(err)
	}
	out, err := w.s.ActivateStage(context.Background(), b, n, allowStage)
	if err != nil || out.Status != "activated" || out.AccessEnded {
		t.Fatalf("replacement lost activation receipt: %+v %v", out, err)
	}
	if err := destroy(w.s, con1, next); err != nil {
		t.Fatal(err)
	}
	out, err = w.s.ActivateStage(context.Background(), b, n, allowStage)
	if err != nil || out.Status != "activated" || !out.AccessEnded {
		t.Fatalf("ended access retained account: %+v %v", out, err)
	}
}

func TestDestroyBeforeFirstActivationRetiresTheAccountAcrossConnections(t *testing.T) {
	for _, mode := range []string{"direct", "restart", "backup_catch_up"} {
		t.Run(mode, func(t *testing.T) {
			w := stagingWorld(t)
			first, a, asc := w.begin(t, "cse_unactivated_first", con1)
			second, b, bsc := w.begin(t, "cse_unactivated_second", con2)
			w.stage(t, first, a, asc)
			w.stage(t, second, b, bsc)
			if mode != "direct" {
				backup := filepath.Join(w.dir, "snapshot.db")
				copyFile(t, filepath.Join(w.dir, "state.db"), backup)
				if err := w.s.Close(); err != nil {
					t.Fatal(err)
				}
				if mode == "backup_catch_up" {
					copyFile(t, backup, filepath.Join(w.dir, "state.db"))
				}
				var err error
				w.s, err = store.Open(context.Background(), store.Options{Path: filepath.Join(w.dir, "state.db"), KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
				if err != nil {
					t.Fatal(err)
				}
				defer w.s.Close()
			}
			if mode == "backup_catch_up" {
				if err := w.s.CatchUp(context.Background(), store.Standing{Highest: b, Retired: []store.Order{{Connection: con1, Slot: "default", UpTo: b}}}, false); err != nil {
					t.Fatal(err)
				}
			} else if err := destroy(w.s, con1, b); err != nil {
				t.Fatal(err)
			}
			out, err := w.s.ActivateStage(context.Background(), second, b, allowStage)
			if err != nil || out.Status != "dropped" || out.Code != "access_ended" {
				t.Fatalf("destruction left another staged attempt: %+v %v", out, err)
			}
		})
	}
}
func TestTerminalActionsRefuseChangedImmutableBindingAcrossRestart(t *testing.T) {
	for _, terminal := range []string{"activated", "cancelled", "expired"} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/restart=%t", terminal, restart), func(t *testing.T) {
				w := stagingWorld(t)
				b, n, sc := w.begin(t, "cse_terminal_binding", con1)
				w.stage(t, b, n, sc)
				switch terminal {
				case "activated":
					if _, err := w.s.ActivateStage(context.Background(), b, n, allowStage); err != nil {
						t.Fatal(err)
					}
				case "cancelled":
					if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(b, n); return err }); err != nil {
						t.Fatal(err)
					}
				case "expired":
					w.clock.Advance(5 * time.Minute)
					if err := w.s.ExpireStaged(context.Background()); err != nil {
						t.Fatal(err)
					}
				}
				if restart {
					if err := w.s.Close(); err != nil {
						t.Fatal(err)
					}
					var err error
					w.s, err = store.Open(context.Background(), store.Options{Path: filepath.Join(w.dir, "state.db"), KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
					if err != nil {
						t.Fatal(err)
					}
					defer w.s.Close()
				}
				for name, change := range map[string]func(*store.StageBinding){"owner": func(b *store.StageBinding) { b.Owner = "usr_other" }, "connection": func(b *store.StageBinding) { b.Connection = con2 }, "slot": func(b *store.StageBinding) { b.Slot = "stream" }, "reconnect": func(b *store.StageBinding) { b.Reconnect = con2 }, "authorization": func(b *store.StageBinding) { b.Authorization = "another" }} {
					changed := b
					change(&changed)
					for op, action := range map[string]func(*store.Tx) (store.StageOutcome, error){
						"begin": func(tx *store.Tx) (store.StageOutcome, error) {
							return tx.BeginStage(changed, w.clock.Now().Add(10*time.Minute).UnixMilli())
						},
						"stage": func(tx *store.Tx) (store.StageOutcome, error) {
							return tx.PutStaged(changed, n, sc, w.clock.Now().Add(5*time.Minute).UnixMilli(), store.StageAccount{Connector: "github", ID: "1"}, allowStage)
						},
						"activate": func(tx *store.Tx) (store.StageOutcome, error) {
							return tx.ActivateStaged(changed, n, sc, 0, false, allowStage)
						},
						"drop": func(tx *store.Tx) (store.StageOutcome, error) { return tx.DropStage(changed, n) },
					} {
						err := w.s.Update(func(tx *store.Tx) error {
							out, err := action(tx)
							if out.Status == "activated" {
								t.Errorf("%s/%s returned old success", name, op)
							}
							return err
						})
						if !errors.Is(err, store.ErrStageBindingMismatch) {
							t.Errorf("%s/%s: %v", name, op, err)
						}
					}
					if out, err := w.s.ActivateStage(context.Background(), changed, n, allowStage); !errors.Is(err, store.ErrStageBindingMismatch) || out.Status == "activated" {
						t.Errorf("%s/wrapper: %+v %v", name, out, err)
					}
				}
			})
		}
	}
}

func TestRestoredDropKeepsItsBindingDigest(t *testing.T) {
	w := stagingWorld(t)
	binding := store.StageBinding{Session: "cse_unknown_drop", Connection: con1, Slot: "default", Owner: "usr_a", Authorization: "read"}
	if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(binding, 100); return err }); err != nil {
		t.Fatal(err)
	}
	changed := binding
	changed.Owner = "usr_other"
	if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(changed, 100); return err }); !errors.Is(err, store.ErrStageBindingMismatch) {
		t.Fatalf("restored drop changed its binding: %v", err)
	}
	if err := w.s.Update(func(tx *store.Tx) error {
		_, err := tx.BeginStage(changed, w.clock.Now().Add(time.Minute).UnixMilli())
		return err
	}); !errors.Is(err, store.ErrStageBindingMismatch) {
		t.Fatalf("restored begin changed its binding: %v", err)
	}
}

// The one-use exchange boundary is durable: a crash never sends a code twice or claims it was staged.
func TestStagingExchangeClaimSurvivesRestart(t *testing.T) {
	w := stagingWorld(t)
	binding := store.StageBinding{Session: "cse_exchange", Connection: con1, Slot: "default", Owner: "usr_a", Scopes: []string{"repo"}}
	var out store.StageOutcome
	err := w.s.Update(func(tx *store.Tx) error {
		var err error
		out, err = tx.BeginStage(binding, testkit.Epoch.Add(time.Minute).UnixMilli())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	gen := out.Generation
	if err := w.s.Update(func(tx *store.Tx) error {
		var claimed bool
		var err error
		out, claimed, err = tx.ClaimStageExchange(binding, gen)
		if err == nil && !claimed {
			t.Fatal("first exchange wasn't claimed")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Close(); err != nil {
		t.Fatal(err)
	}
	var reopenErr error
	w.s, reopenErr = store.Open(context.Background(), store.Options{Path: filepath.Join(w.dir, "state.db"), KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
	if reopenErr != nil {
		t.Fatal(reopenErr)
	}
	t.Cleanup(func() { _ = w.s.Close() })
	if err := w.s.Update(func(tx *store.Tx) error {
		var claimed bool
		var err error
		out, claimed, err = tx.ClaimStageExchange(binding, gen)
		if claimed {
			t.Fatal("uncertain code was claimed again")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out.Status != "dropped" || out.Code != "exchange_lost" {
		t.Fatalf("uncertain exchange: %+v", out)
	}
	changed := binding
	changed.Scopes = []string{"other"}
	if err := w.s.View(func(tx *store.Tx) error { _, err := tx.StagingDetails(changed, gen); return err }); !errors.Is(err, store.ErrStageBindingMismatch) {
		t.Fatalf("changed scope: %v", err)
	}
}

func TestRepeatedBeginDoesNotRenewItsDeadline(t *testing.T) {
	w := stagingWorld(t)
	binding := store.StageBinding{Session: "cse_fixed_deadline", Connection: con1, Slot: "default", Owner: "usr_a"}
	firstDeadline := w.clock.Now().Add(10 * time.Minute).UnixMilli()
	var first, again store.StageOutcome
	if err := w.s.Update(func(tx *store.Tx) error {
		var err error
		first, err = tx.BeginStage(binding, firstDeadline)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(time.Minute)
	if err := w.s.Update(func(tx *store.Tx) error {
		var err error
		again, err = tx.BeginStage(binding, w.clock.Now().Add(10*time.Minute).UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if again.Generation != first.Generation {
		t.Fatal("begin retry allocated another generation")
	}
	if err := w.s.View(func(tx *store.Tx) error {
		details, err := tx.StagingDetails(binding, first.Generation)
		if err == nil && details.Deadline != firstDeadline {
			t.Fatal("retry renewed the original deadline")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
