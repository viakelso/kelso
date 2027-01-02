package store_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

func openContinuationStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	s, dir := open(t)
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con1)) }); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func continuationBinding(t *testing.T, s *store.Store) store.MCPBinding {
	t.Helper()
	lineage, _, err := s.MCPLineage(context.Background(), con1, "default")
	if err != nil {
		t.Fatal(err)
	}
	var generation uint64
	if err := s.View(func(tx *store.Tx) error {
		m, _, err := tx.CredentialMeta(con1, "default")
		generation = m.Generation
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return store.MCPBinding{Round: 1, Connection: con1, Slot: "default", Server: "mail", Endpoint: "https://mcp.example/mail", Protocol: "2026-07-28", Tool: "read", Requester: "agt-requester", Consumer: "programs", Definition: sha256.Sum256([]byte("definition")), Arguments: sha256.Sum256([]byte("arguments")), Question: sha256.Sum256([]byte("question")), Lineage: lineage, Generation: generation}
}
func putContinuation(t *testing.T, s *store.Store, b store.MCPBinding, material []byte) string {
	t.Helper()
	id, err := s.PutMCPContinuation(context.Background(), b, material, time.Now().Add(time.Hour), 1<<20, 64, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
func getContinuation(t *testing.T, s *store.Store, id string) *store.MCPContinuation {
	t.Helper()
	c, err := s.MCPContinuation(context.Background(), con1, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Clear)
	return c
}

// Concurrent answers claim one durable round once. After a restart a dispatched round is still dispatched, never a
// pending question that may be sent again. Opaque state is absent from formatting, JSON and the file's plaintext.
func TestMCPContinuationHasOneClaimAcrossRestart(t *testing.T) {
	ctx := context.Background()
	s, dir := openContinuationStore(t)
	pasted(t, s)
	b := continuationBinding(t, s)
	material := []byte(canary.New("continuation-state"))
	defer clear(material)
	id := putContinuation(t, s, b, material)
	original := getContinuation(t, s, id)
	encoded, err := json.Marshal(original)
	if err != nil || bytes.Contains(encoded, material) {
		t.Fatal("JSON disclosed private material")
	}
	for _, printed := range []string{fmt.Sprint(original), fmt.Sprintf("%#v", struct{ c *store.MCPContinuation }{original})} {
		if strings.Contains(printed, string(material)) {
			t.Fatal("formatting disclosed private material")
		}
	}
	var winners atomic.Int32
	var claims sync.WaitGroup
	for range 8 {
		claims.Go(func() {
			current, err := s.MCPContinuation(ctx, con1, id)
			if err != nil {
				t.Error(err)
				return
			}
			defer current.Clear()
			err = s.ClaimMCPContinuation(ctx, current, sha256.Sum256([]byte("answer")))
			if err == nil {
				winners.Add(1)
			} else if !errors.Is(err, store.ErrMCPClaimed) {
				t.Error(err)
			}
		})
	}
	claims.Wait()
	if winners.Load() != 1 {
		t.Fatalf("claims: %d", winners.Load())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "state.db"))
	if err != nil || bytes.Contains(raw, material) {
		t.Fatal("private material appeared in the state file")
	}
	s, err = store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	restored := getContinuation(t, s, id)
	if restored.Stage != store.MCPDispatched || !bytes.Equal(restored.Material(), material) {
		t.Fatal("restart lost dispatch state or private material")
	}
	if err := s.ClaimMCPContinuation(ctx, restored, sha256.Sum256([]byte("late answer"))); !errors.Is(err, store.ErrMCPClaimed) {
		t.Fatalf("reclaimed after restart: %v", err)
	}
	restored.Stage = store.MCPPending
	if err := s.ClaimMCPContinuation(ctx, restored, sha256.Sum256([]byte("mutated answer"))); !errors.Is(err, store.ErrMCPClaimed) {
		t.Fatalf("mutated view reclaimed: %v", err)
	}
}

// A renewal keeps a consent's sign-in identity. A fresh sign-in changes it, so its account cannot answer an older
// account's question, even when it occupies the same slot and has the same scopes.
func TestMCPContinuationFollowsTheSignInAcrossRenewal(t *testing.T) {
	ctx := context.Background()
	s, _ := openContinuationStore(t)
	n := consentNumber(t, s)
	credential := agreed(t, s, store.Workspace, n)
	binding := continuationBinding(t, s)
	id := putContinuation(t, s, binding, []byte(canary.New("pending-renewal")))
	credential.Secret = store.NewSecret([]byte(canary.New("renewed-token")))
	if _, err := s.CommitRotated(ctx, credential, credential.Version); err != nil {
		t.Fatal(err)
	}
	if err := s.ClaimMCPContinuation(ctx, getContinuation(t, s, id), sha256.Sum256([]byte("one-time"))); err != nil {
		t.Fatalf("renewal discarded pending question: %v", err)
	}
	id = putContinuation(t, s, continuationBinding(t, s), []byte(canary.New("pending-sign-in")))
	agreed(t, s, store.Workspace, consentNumber(t, s))
	if err := s.ClaimMCPContinuation(ctx, getContinuation(t, s, id), sha256.Sum256([]byte("one-time"))); !errors.Is(err, store.ErrRetired) {
		t.Fatalf("new sign-in answered old question: %v", err)
	}
}

// Deleting a credential or connection removes private continuation material, not only its pending status.
func TestMCPContinuationsAreRemovedWithTheirCredential(t *testing.T) {
	for _, connection := range []bool{false, true} {
		t.Run(fmt.Sprint(connection), func(t *testing.T) {
			s, _ := openContinuationStore(t)
			pasted(t, s)
			id := putContinuation(t, s, continuationBinding(t, s), []byte(canary.New("pending-removal")))
			if err := s.Update(func(tx *store.Tx) error {
				if connection {
					return tx.DeleteRecord(con1)
				}
				_, err := tx.DeleteCredential(con1, "default")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.MCPContinuation(context.Background(), con1, id); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("private material survived removal: %v", err)
			}
		})
	}
}

// A stored stage is authenticated. Editing dispatched to pending or copying a ciphertext to another binding cannot
// produce another usable round.
func TestMCPContinuationMetadataCannotChangeItsMeaning(t *testing.T) {
	s, _ := openContinuationStore(t)
	pasted(t, s)
	id := putContinuation(t, s, continuationBinding(t, s), []byte(canary.New("pending-authentication")))
	if err := s.ClaimMCPContinuation(context.Background(), getContinuation(t, s, id), sha256.Sum256([]byte("answer"))); err != nil {
		t.Fatal(err)
	}
	if err := s.Damage(false, func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte("mcp_continuations"))
		key := []byte(con1 + "\x00" + id)
		var row struct {
			V    uint                      `cbor:"v"`
			Meta store.MCPContinuationMeta `cbor:"meta"`
			KRef string                    `cbor:"kref"`
			WDEK []byte                    `cbor:"wdek"`
			CT   []byte                    `cbor:"ct"`
		}
		if err := dcbor.Unmarshal(bucket.Get(key), &row); err != nil {
			return err
		}
		row.Meta.Stage = store.MCPPending
		raw, err := dcbor.Marshal(row)
		if err != nil {
			return err
		}
		return bucket.Put(key, raw)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MCPContinuation(context.Background(), con1, id); err == nil {
		t.Fatal("edited dispatch state opened")
	}
}

// Limits refuse the whole round. Terminal material is retained for the configured time after the end, while a late
// answer to an open round is refused at its original service deadline.
func TestMCPContinuationLimitsExpiryAndRetention(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	s, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con1)) }); err != nil {
		t.Fatal(err)
	}
	pasted(t, s)
	binding := continuationBinding(t, s)
	material := []byte(canary.New("bounded-continuation"))
	defer clear(material)
	deadline := clock.Add(time.Hour)
	if _, err := s.PutMCPContinuation(ctx, binding, material, deadline, len(material)-1, 1, 24*time.Hour); err == nil || !strings.Contains(err.Error(), "mcp_continuation_max_bytes") {
		t.Fatalf("size limit: %v", err)
	}
	id, err := s.PutMCPContinuation(ctx, binding, material, deadline, len(material), 1, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutMCPContinuation(ctx, binding, material, deadline, len(material), 1, 24*time.Hour); err == nil || !strings.Contains(err.Error(), "mcp_continuations_per_connection") {
		t.Fatalf("count limit: %v", err)
	}
	clock = deadline
	if err := s.ClaimMCPContinuation(ctx, getContinuation(t, s, id), sha256.Sum256([]byte("late"))); !errors.Is(err, store.ErrMCPExpired) {
		t.Fatalf("late answer: %v", err)
	}
	clock = clock.Add(24 * time.Hour)
	if err := s.SweepMCPContinuations(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MCPContinuation(ctx, con1, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired material remains: %v", err)
	}
	id, err = s.PutMCPContinuation(ctx, binding, material, clock.Add(time.Hour), len(material), 1, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ClaimMCPContinuation(ctx, getContinuation(t, s, id), sha256.Sum256([]byte("answer"))); err != nil {
		t.Fatal(err)
	}
	result := []byte(canary.New("kept-terminal-result"))
	defer clear(result)
	if err := s.EndMCPContinuation(ctx, getContinuation(t, s, id), result, len(result), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(23 * time.Hour)
	if err := s.SweepMCPContinuations(); err != nil {
		t.Fatal(err)
	}
	terminal := getContinuation(t, s, id)
	if terminal.Stage != store.MCPEnded || !bytes.Equal(terminal.Material(), result) {
		t.Fatal("terminal material was removed early or changed")
	}
	clock = clock.Add(time.Hour)
	if _, err := s.MCPContinuation(ctx, con1, id); !errors.Is(err, store.ErrMCPExpired) {
		t.Fatalf("retained result readable after expiry before sweep: %v", err)
	}
	if err := s.SweepMCPContinuations(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MCPContinuation(ctx, con1, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("terminal material outlived retention: %v", err)
	}
}

// Rotating the store key for another sign-in preserves this round. Destroying this sign-in removes both the active
// continuation and the ability to open its old encrypted copy with the keys that remain.
func TestMCPContinuationFollowsManagedKeyDestruction(t *testing.T) {
	ctx := context.Background()
	s, _, dir := managed(t)
	one := generation(t, s)
	if err := signIn(s, con1, one, canary.New("first-sign-in")); err != nil {
		t.Fatal(err)
	}
	two := generation(t, s)
	if err := signIn(s, con2, two, canary.New("other-sign-in")); err != nil {
		t.Fatal(err)
	}
	id := putContinuation(t, s, continuationBinding(t, s), []byte(canary.New("managed-continuation")))
	if err := destroy(s, con2, two); err != nil {
		t.Fatal(err)
	}
	if getContinuation(t, s, id).Stage != store.MCPPending {
		t.Fatal("another sign-in's key rotation lost the round")
	}
	old := filepath.Join(t.TempDir(), "state.db")
	copyFile(t, filepath.Join(dir, "state.db"), old)
	if err := destroy(s, con1, one); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MCPContinuation(ctx, con1, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("retired sign-in kept a continuation: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	copyFile(t, old, filepath.Join(dir, "state.db"))
	restored, err := openManaged(t, dir, keyring(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if value, err := restored.MCPContinuation(ctx, con1, id); err == nil {
		value.Clear()
		t.Fatal("old continuation opens after its key was destroyed")
	}
}

// A crash after dispatch cannot wait for a seven-day service deadline to remove its private state. No terminal
// callback is needed for retention, and the original service deadline stays exact.
func TestMCPDispatchedRetentionDoesNotWaitForTheQuestionDeadline(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	dir := t.TempDir()
	s, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con1)) }); err != nil {
		t.Fatal(err)
	}
	pasted(t, s)
	binding := continuationBinding(t, s)
	material := []byte(canary.New("long-deadline"))
	defer clear(material)
	deadline := now.Add(7 * 24 * time.Hour)
	id, err := s.PutMCPContinuation(ctx, binding, material, deadline, 1<<20, 64, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ClaimMCPContinuation(ctx, getContinuation(t, s, id), sha256.Sum256([]byte("answer"))); err != nil {
		t.Fatal(err)
	}
	claimed := getContinuation(t, s, id)
	if claimed.Deadline != deadline.UnixMilli() || claimed.DropAt != now.Add(24*time.Hour).UnixMilli() {
		t.Fatal("claim changed the service deadline or retained state too long")
	}
	now = now.Add(24 * time.Hour)
	if err := s.SweepMCPContinuations(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MCPContinuation(ctx, con1, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("dispatched state outlived retention", err)
	}
}

func TestMCPRetentionDoesNotEraseAResponseStillInFlight(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	dir := t.TempDir()
	s, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con1)) }); err != nil {
		t.Fatal(err)
	}
	pasted(t, s)
	id, err := s.PutMCPContinuation(ctx, continuationBinding(t, s), []byte("private state"), now.Add(time.Hour), 1<<20, 64, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	release := s.ProtectMCPContinuation(con1, id)
	defer release()
	if err := s.ClaimMCPContinuation(ctx, getContinuation(t, s, id), sha256.Sum256([]byte("answer"))); err != nil {
		t.Fatal(err)
	}
	claimed := getContinuation(t, s, id)
	now = now.Add(2 * time.Second)
	if err := s.SweepMCPContinuations(); err != nil {
		t.Fatal(err)
	}
	if err := s.EndMCPContinuation(ctx, claimed, []byte(`{"known":"result"}`), 1<<20, time.Second); err != nil {
		t.Fatal("in-flight state was swept before its result could be recorded", err)
	}
	release()
	ended := getContinuation(t, s, id)
	if ended.Stage != store.MCPEnded {
		t.Fatal("known result was lost")
	}
	now = now.Add(time.Second)
	if err := s.SweepMCPContinuations(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MCPContinuation(ctx, con1, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("completed state outlived retention", err)
	}
}

func TestAFullSizeMCPContinuationKeepsItsPrivateMaterialAndDispatchState(t *testing.T) {
	ctx := context.Background()
	s, _ := openContinuationStore(t)
	pasted(t, s)
	material := bytes.Repeat([]byte("x"), 2<<20)
	defer clear(material)
	id, err := s.PutMCPContinuation(ctx, continuationBinding(t, s), material, time.Now().Add(time.Hour), len(material), 64, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pending := getContinuation(t, s, id)
	if !bytes.Equal(pending.Material(), material) {
		t.Fatal("full-size private material could not be read")
	}
	if err := s.ClaimMCPContinuation(ctx, pending, sha256.Sum256([]byte("answer"))); err != nil {
		t.Fatal(err)
	}
	dispatched := getContinuation(t, s, id)
	if err := s.EndMCPContinuation(ctx, dispatched, material, len(material), time.Hour); err != nil {
		t.Fatal(err)
	}
	ended := getContinuation(t, s, id)
	if ended.Stage != store.MCPEnded || !bytes.Equal(ended.Material(), material) {
		t.Fatal("a full-size terminal result lost its dispatch state or private material")
	}
	oversized := bytes.Repeat([]byte("x"), 3<<20)
	defer clear(oversized)
	_, err = s.PutMCPContinuation(ctx, continuationBinding(t, s), oversized, time.Now().Add(time.Hour), len(oversized), 64, time.Hour)
	if !errors.Is(err, store.ErrMCPContinuationMaxBytes) {
		t.Fatal("an oversized encoded continuation row was accepted", err)
	}
}

// A question nobody will answer leaves at once. One whose answer may have been sent keeps its record: its result is looked
// up by it.
func TestOnlyAnUnansweredMCPContinuationCanBeDropped(t *testing.T) {
	ctx := context.Background()
	s, _ := openContinuationStore(t)
	pasted(t, s)
	pending := putContinuation(t, s, continuationBinding(t, s), []byte(`{}`))
	claimed := putContinuation(t, s, continuationBinding(t, s), []byte(`{}`))
	if err := s.ClaimMCPContinuation(ctx, getContinuation(t, s, claimed), sha256.Sum256([]byte("answer"))); err != nil {
		t.Fatal(err)
	}
	count := func(want int) {
		t.Helper()
		if n, err := s.MCPContinuations(con1); err != nil || n != want {
			t.Fatalf("%d kept, want %d: %v", n, want, err)
		}
	}
	count(2)
	for _, id := range []string{"unknown", claimed} {
		if err := s.DropMCPContinuation(con1, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DropMCPContinuation("con_other", pending); err != nil {
		t.Fatal(err)
	}
	count(2)
	if err := s.DropMCPContinuation(con1, pending); err != nil {
		t.Fatal(err)
	}
	count(1)
	if got := getContinuation(t, s, claimed); got.Stage == store.MCPPending {
		t.Fatal("the answered one changed")
	}
}

// A question on a live session is given up through its session alone, so its id by itself frees only one without a session.
func TestAQuestionIsGivenUpByItsIDOnlyWithoutASession(t *testing.T) {
	const stateless = "2026-07-28"
	s, _ := openContinuationStore(t)
	pasted(t, s)
	b := continuationBinding(t, s)
	kept := putContinuation(t, s, b, []byte("waiting"))
	given := putContinuation(t, s, b, []byte("waiting"))
	b.Protocol, b.Run = "2025-11-25", "run-1"
	live := putContinuation(t, s, b, []byte("waiting"))
	for _, id := range []string{live, given} {
		if err := s.DropMCPQuestion(id, stateless); err != nil {
			t.Fatal(err)
		}
	}
	for id, want := range map[string]bool{live: true, given: false, kept: true} {
		c, err := s.MCPContinuation(t.Context(), con1, id)
		if (err == nil) != want {
			t.Errorf("live %v: kept %v, want %v", id == live, err == nil, want)
		}
		if err == nil {
			c.Clear()
		}
	}
}
