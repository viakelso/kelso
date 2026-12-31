package store_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

const (
	row1 = con1 + "\x00default"
	row2 = con2 + "\x00default"
	// the row of product's withdrawn consent
	rowW = row1 + "\x00" + store.ConsumerProduct + "\x00product-a"
)

type change = func(*bolt.Tx) error

func remove(bucket, key string) change {
	return func(tx *bolt.Tx) error { return tx.Bucket([]byte(bucket)).Delete([]byte(key)) }
}

func put(bucket, key string, v []byte) change {
	return func(tx *bolt.Tx) error { return tx.Bucket([]byte(bucket)).Put([]byte(key), v) }
}

func shorten(bucket, key string) change {
	return func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(bucket)).Get([]byte(key))
		return put(bucket, key, slices.Clone(v[:len(v)-1]))(tx)
	}
}

func number(key string, n uint64) change {
	return put("meta", key, binary.BigEndian.AppendUint64(nil, n))
}

// field changes one field of a stored row.
func field(bucket, key, name string, v any) change {
	return func(tx *bolt.Tx) error {
		row := map[string]any{}
		if err := dcbor.Unmarshal(tx.Bucket([]byte(bucket)).Get([]byte(key)), &row); err != nil {
			return err
		}
		row[name] = v
		b, err := dcbor.Marshal(row)
		if err != nil {
			return err
		}
		return put(bucket, key, b)(tx)
	}
}

// used returns a store where con1 holds sign-in 3 after sign-in 1 was destroyed and a product's consent was withdrawn, con2
// holds sign-in 2, and a key change was interrupted after the backend made the new key.
func used(t *testing.T) (*store.Store, *faultyKeys, string, store.Enrolment) {
	t.Helper()
	s, kw, dir, e := enrolled(t)
	if err := destroy(s, con1, 1); err != nil {
		t.Fatal(err)
	}
	if err := signIn(s, con1, generation(t, s), "secret of "+con1); err != nil {
		t.Fatal(err)
	}
	kw.afterRotate = true
	if err := signIn(s, con1, generation(t, s), "secret of "+con1); err != nil { // replaces one, so the key must go
		t.Fatal(err)
	}
	if err := s.DestroyRetired(context.Background()); !errors.Is(err, errKeys) {
		t.Fatal(err)
	}
	kw.afterRotate = false
	withdraw(t, s, product, 2)
	return s, kw, dir, e
}

// Each thing the gateway's word is measured against is removed, shortened and lowered. The file then never says what it
// has, never changes a key, also when the host accepts the loss of a key, and the healthy file can still come back.
func TestDamagedStoreStaysHeld(t *testing.T) {
	type damage struct {
		name   string
		change change
		// agree: also with a checksum that fits. Without it the checksum alone may be what notices.
		agree bool
	}
	cases := []damage{
		{"no checksum", remove("meta", "sum"), false},
		{"short checksum", shorten("meta", "sum"), false},

		{"no highest number", remove("meta", "generation"), true},
		{"short highest number", shorten("meta", "generation"), true},
		{"highest number lower than a sign-in in use", number("generation", 3), true},
		{"highest number zero", number("generation", 0), true},
		{"impossible highest number", number("generation", store.MaxGeneration+1), true},

		{"no count of retirements", remove("meta", "retired"), true},
		{"short count of retirements", shorten("meta", "retired"), true},
		{"count of retirements lower than what was destroyed", number("retired", 0), true},
		{"no count of destructions", remove("meta", "destroyed"), true},
		{"short count of destructions", shorten("meta", "destroyed"), true},
		{"count of destructions lowered", number("destroyed", 0), false},
		{"no count of replacements", remove("meta", "replaced"), true},
		{"short count of replacements", shorten("meta", "replaced"), true},
		{"count of replacements lowered", number("replaced", 0), true},
		{"more replaced than retired", number("replaced", 9), true},
		{"no plan of the open key change", remove("meta", "next_key"), false},
		{"short plan of the open key change", shorten("meta", "next_key"), true},
		{"plan for no version", put("meta", "next_key", make([]byte, 17)), true},

		{"other orders for unknown connections", put("meta", "strangers", make([]byte, 32)), false},
		{"short digest of those orders", put("meta", "strangers", []byte{1}), true},

		{"no key reference", remove("meta", "store_key"), true},
		{"short key reference", shorten("meta", "store_key"), true},
		{"no check value", remove("meta", "key_check"), true},
		{"short check value", shorten("meta", "key_check"), false},
		{"neither key reference nor check value", func(tx *bolt.Tx) error {
			return errors.Join(remove("meta", "store_key")(tx), remove("meta", "key_check")(tx))
		}, true},
		{"new and in use", put("meta", "new", []byte{1}), true},
		{"new with credentials", func(tx *bolt.Tx) error {
			return errors.Join(remove("meta", "store_key")(tx), remove("meta", "key_check")(tx), number("replaced", 0)(tx),
				number("destroyed", 0)(tx), put("meta", "new", []byte{1})(tx))
		}, true},

		{"no row of a slot", remove("generations", row2), true},
		{"short row of a slot", shorten("generations", row2), true},
		{"lower sign-in in a slot's row", field("generations", row1, "newest", 2), true},
		{"lower retirement in a slot's row", field("generations", row1, "retired", 0), false},
		{"retirement beyond the highest number", field("generations", row1, "retired", 9), true},
		{"sign-in in use is retired", field("generations", row1, "retired", 4), true},

		{"no withdrawn consent", remove("consents", rowW), false},
		{"short withdrawn consent", shorten("consents", rowW), true},
		{"withdrawn up to a lower number", field("consents", rowW, "withdrawn", 1), false},
		{"withdrawn up to nothing", field("consents", rowW, "withdrawn", 0), true},
		{"withdrawn beyond the highest number", field("consents", rowW, "withdrawn", 9), true},
		{"a consent beyond the highest number", field("consents", rowW, "newest", 9), true},

		{"short credential", shorten("credentials", row1), true},
		{"credential without a number", field("credentials", row1, "gen", 0), true},
		{"credential of an earlier sign-in", field("credentials", row1, "gen", 1), true},
		{"credential with another store's key", field("credentials", row1, "kref",
			`{"backend":"localfile","workspace":"store_00000000000000000000000000000000","purpose":"credential","key_id":"k","version":1}`), true},

		{"no format", remove("meta", "format"), true},
		{"short format", shorten("meta", "format"), true},
		{"no enrolment", remove("meta", "enrolment"), true},
		{"short enrolment", shorten("meta", "enrolment"), true},
		{"no key space", remove("meta", "key_space"), true},
		{"short key space", shorten("meta", "key_space"), true},
		{"no workspace", remove("meta", "workspace"), true},
		{"short workspace", shorten("meta", "workspace"), true},
		{"no group", remove("meta", "group"), true},
	}
	for _, b := range []string{"meta", "generations", "credentials", "records", "ids", "consents"} {
		cases = append(cases, damage{"no bucket " + b, func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte(b)) }, false})
	}
	for _, c := range cases {
		for _, agree := range []bool{false, true} {
			name := c.name
			if agree {
				if !c.agree {
					continue
				}
				name += ", fitting checksum"
			}
			t.Run(name, func(t *testing.T) {
				s, kw, dir, e := used(t)
				_ = s.Close()
				file := filepath.Join(dir, "state.db")
				copyFile(t, file, file+".healthy")
				s = mustHeld(t, dir, kw, e)
				if err := s.Damage(agree, c.change); err != nil {
					t.Fatal(err)
				}
				_ = s.Close()

				before := versions(kw, e)
				if len(before) != 2 {
					t.Fatalf("keys %v, want the store's and one of an open change", before)
				}
				s, err := openHeld(t, dir, kw, e)
				if err == nil {
					if st, err := s.Standing(); !errors.Is(err, store.ErrCorrupt) {
						t.Errorf("standing %+v, %v, want ErrCorrupt", st, err)
					}
					for _, newKey := range []bool{false, true} {
						if err := s.CatchUp(context.Background(), store.Standing{Highest: 3}, newKey); !errors.Is(err, store.ErrCorrupt) {
							t.Errorf("catching up, new key %t: %v, want ErrCorrupt", newKey, err)
						}
					}
					if _, err := s.NewGeneration(); !errors.Is(err, store.ErrHeld) {
						t.Errorf("a new number: %v, want ErrHeld", err)
					}
					_ = s.Close()
				} else if !errors.Is(err, store.ErrCorrupt) && !errors.Is(err, store.ErrInvalid) {
					t.Errorf("opening: %v", err)
				}
				if got := versions(kw, e); !slices.Equal(got, before) {
					t.Fatalf("keys %v, before %v", got, before)
				}
				copyFile(t, file+".healthy", file)
				s = mustHeld(t, dir, kw, e)
				catchUp(t, s, 3)
				opens(t, s, con1, "secret of "+con1)
				opens(t, s, con2, "secret of "+con2)
			})
		}
	}
}

// The store's own reference says one key, but a credential needs another that the backend still has.
func TestCatchingUpKeepsAKeyThatACredentialNeeds(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	var raw []byte
	if err := s.View(func(tx *store.Tx) error { raw = tx.RawCredential(con2, "default"); return nil }); err != nil {
		t.Fatal(err)
	}
	kw.destroy = true // the old key stays
	if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
		t.Fatal(err)
	}
	kw.destroy = false
	if err := s.Damage(true, func(tx *bolt.Tx) error {
		return errors.Join(put("credentials", row2, raw)(tx), number("replaced", 1)(tx), number("destroyed", 1)(tx))
	}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	before := versions(kw, e)
	s = mustHeld(t, dir, kw, e)
	if err := s.CatchUp(context.Background(), store.Standing{Highest: 2}, false); !errors.Is(err, store.ErrKeyUnknown) {
		t.Fatalf("%v, want ErrKeyUnknown", err)
	}
	if got := versions(kw, e); len(before) != 2 || !slices.Equal(got, before) {
		t.Fatalf("keys %v, before %v", got, before)
	}
	// Nothing is damaged, so the host can decide to go on. The credential comes along, because its key is there.
	if err := s.CatchUp(context.Background(), store.Standing{Highest: 2}, true); err != nil {
		t.Fatal(err)
	}
	if got := versions(kw, e); len(got) != 1 {
		t.Fatalf("keys %v, want one", got)
	}
	opens(t, s, con2, "secret of "+con2)
}

// A file from before the first key, or one that was made in the place of a lost one, isn't a new store when the backend has
// keys: a newer file needs them.
func TestNewStoreBesideKeysWaitsForTheHost(t *testing.T) {
	for _, keys := range []int{1, 2} {
		dir, e := t.TempDir(), enrolment()
		kw := &faultyKeys{Keyring: keyring(t, dir)}
		for range keys {
			if _, err := kw.Rotate(context.Background(), keywrap.WorkspaceID(e.KeySpace), keywrap.PurposeCredential); err != nil {
				t.Fatal(err)
			}
		}
		before := versions(kw, e)
		s := mustHeld(t, dir, kw, e)
		if err := s.CatchUp(context.Background(), store.Standing{}, false); !errors.Is(err, store.ErrKeyUnknown) {
			t.Fatalf("%d keys: %v, want ErrKeyUnknown", keys, err)
		}
		if got := versions(kw, e); !slices.Equal(got, before) {
			t.Fatalf("keys %v, before %v", got, before)
		}
		if err := s.CatchUp(context.Background(), store.Standing{}, true); err != nil {
			t.Fatalf("the host accepted it: %v", err)
		}
		if got := versions(kw, e); len(got) != 1 || slices.Contains(before, got[0]) {
			t.Fatalf("keys %v, want one new key", got)
		}
	}
}

func TestMissingStoreIsntMadeAnew(t *testing.T) {
	for _, empty := range []bool{false, true} {
		s, kw, dir, e := enrolled(t)
		_ = s.Close()
		file := filepath.Join(dir, "state.db")
		copyFile(t, file, file+".healthy")
		before := versions(kw, e)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		if empty {
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		o := store.Options{Path: file, KeyWrapper: kw, Workspace: workspace, BrokerGroup: group, Managed: true, Enrolment: &e}
		if _, err := store.Open(context.Background(), o); !errors.Is(err, store.ErrNoStore) {
			t.Fatalf("empty %t: %v, want ErrNoStore", empty, err)
		}
		if fi, err := os.Stat(file); empty && (err != nil || fi.Size() != 0) || !empty && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("empty %t: the refused file was made: %v", empty, err)
		}
		if got := versions(kw, e); !slices.Equal(got, before) {
			t.Fatalf("keys %v, before %v", got, before)
		}
		copyFile(t, file+".healthy", file)
		o.Create = true
		if _, err := store.Open(context.Background(), o); !errors.Is(err, store.ErrInvalid) {
			t.Fatalf("creating a store that exists: %v, want ErrInvalid", err)
		}
		s = mustHeld(t, dir, kw, e)
		catchUp(t, s, 2)
		opens(t, s, con1, "secret of "+con1)
	}
}

// The newer file has another key than its older copy, and the backend still has both, because the last step failed.
func TestOlderCopyLeavesTheNewerKey(t *testing.T) {
	for name, word := range map[string]store.Standing{
		"nothing new": {Highest: 3},
		"an order":    {Highest: 3, Retired: []store.Order{upTo(con1, 1)}},
	} {
		t.Run(name, func(t *testing.T) {
			s, kw, dir, e := enrolled(t)
			file := filepath.Join(dir, "state.db")
			_ = s.Close()
			copyFile(t, file, file+".old")
			s = mustHeld(t, dir, kw, e)
			catchUp(t, s, 2)
			if err := signIn(s, con2, generation(t, s), "newer"); err != nil {
				t.Fatal(err)
			}
			kw.destroy = true
			if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
				t.Fatal(err)
			}
			kw.destroy = false
			_ = s.Close()
			copyFile(t, file, file+".newer")
			copyFile(t, file+".old", file)
			before := versions(kw, e)
			s = mustHeld(t, dir, kw, e)
			if err := s.CatchUp(context.Background(), word, false); !errors.Is(err, store.ErrKeyUnknown) {
				t.Fatalf("%v, want ErrKeyUnknown", err)
			}
			if got := versions(kw, e); !slices.Equal(got, before) {
				t.Fatalf("keys %v, before %v", got, before)
			}
			_ = s.Close()
			copyFile(t, file+".newer", file)
			s = mustHeld(t, dir, kw, e)
			catchUp(t, s, 3, upTo(con1, 1))
			opens(t, s, con2, "newer")
		})
	}
}

// A copy from the middle of a key change looks like the file itself after a crash there, so it may go on. But the key that
// the newer file took from that change stays, and what the gateway knows can show that the copy is old.
func TestCopyFromAKeyChangeLeavesTheNewerKey(t *testing.T) {
	for _, newer := range []bool{false, true} { // whether the newer file took a sign-in since
		s, kw, dir, e := enrolled(t)
		file := filepath.Join(dir, "state.db")
		kw.rotate = true
		if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
			t.Fatal(err)
		}
		kw.rotate = false
		copyFile(t, file, file+".old") // it names the key that isn't made yet
		kw.destroy = true
		if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
			t.Fatal(err)
		}
		highest := uint64(2)
		if newer {
			highest = 3
			if n := generation(t, s); n != highest {
				t.Fatalf("sign-in %d", n)
			}
		}
		kw.destroy = false
		_ = s.Close()
		copyFile(t, file, file+".newer")
		copyFile(t, file+".old", file)
		before := versions(kw, e)
		s = mustHeld(t, dir, kw, e)
		err := s.CatchUp(context.Background(), store.Standing{Highest: highest, Retired: []store.Order{upTo(con1, 1)}}, false)
		if newer {
			if got := versions(kw, e); !errors.Is(err, store.ErrKeyUnknown) || !slices.Equal(got, before) {
				t.Fatalf("%v, keys %v, before %v", err, got, before)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
		copyFile(t, file+".newer", file)
		s = mustHeld(t, dir, kw, e)
		catchUp(t, s, highest, upTo(con1, 1))
		opens(t, s, con2, "secret of "+con2)
	}
}

// The key that a copy from the middle of a key change goes on with must not open what goes after that change began: the newer
// file has it under the same key.
func TestLaterDestructionReplacesTheNewerKeyToo(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	file := filepath.Join(dir, "state.db")
	kw.rotate = true
	if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
		t.Fatal(err)
	}
	kw.rotate, kw.destroy = false, true
	copyFile(t, file, file+".old")
	if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
		t.Fatal(err)
	}
	kw.destroy = false
	_ = s.Close()
	copyFile(t, file+".old", file)
	ring := versions(kw, e)
	s = mustHeld(t, dir, kw, e)
	catchUp(t, s, 2, upTo(con1, 1), upTo(con2, 2))
	for _, r := range versions(kw, e) {
		if slices.Contains(ring, r) {
			t.Fatalf("the newer file's key %v is still there and opens con2's credential", r)
		}
	}
}

// Every stop of a destruction is made up for when the store opens again, also when the gateway has nothing new to say.
func TestCatchingUpFinishesAnOpenDestruction(t *testing.T) {
	for name, fail := range map[string]func(*faultyKeys, bool){
		"rotate":        func(k *faultyKeys, v bool) { k.rotate = v },
		"after rotate":  func(k *faultyKeys, v bool) { k.afterRotate = v },
		"wrap":          func(k *faultyKeys, v bool) { k.wrap = v },
		"destroy":       func(k *faultyKeys, v bool) { k.destroy = v },
		"after destroy": func(k *faultyKeys, v bool) { k.afterDestroy = v },
	} {
		t.Run(name, func(t *testing.T) {
			s, kw, dir, e := enrolled(t)
			old := versions(kw, e)
			fail(kw, true)
			if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
				t.Fatal(err)
			}
			fail(kw, false)
			_ = s.Close()
			s = mustHeld(t, dir, kw, e)
			catchUp(t, s, 2)
			if got := versions(kw, e); len(got) != 1 || slices.Contains(old, got[0]) {
				t.Fatalf("keys %v, want one new key", got)
			}
			opens(t, s, con2, "secret of "+con2)
		})
	}
}

// The hold ends last: a key from an older keyring that is still there would open what was destroyed.
func TestHeldUntilOlderKeysAreGone(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	kw.afterDestroy = true // it went, but nobody heard of it
	if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
		t.Fatal(err)
	}
	kw.afterDestroy = false
	if err := destroy(s, con1, 1); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s = mustHeld(t, dir, kw, e)
	kw.destroy = true
	if err := s.CatchUp(context.Background(), store.Standing{Highest: 2}, false); !errors.Is(err, errKeys) {
		t.Fatalf("%v", err)
	}
	if s.Available() {
		t.Fatal("the store is in use although the older keys may still be there")
	}
}

// A store in use whose key goes, or that finds a newer one, makes no key by itself.
func TestStoreInUseWaitsForTheHost(t *testing.T) {
	ctx := context.Background()
	for name, use := range map[string]func(*store.Store) error{
		"a sign-in":     func(s *store.Store) error { return signIn(s, con1, 3, "new") },
		"a destruction": func(s *store.Store) error { return destroy(s, con1, 1) },
	} {
		for _, lost := range []bool{true, false} {
			if !lost && name == "a sign-in" {
				continue // its key still works
			}
			t.Run(name, func(t *testing.T) {
				s, kw, dir, e := enrolled(t)
				if n := generation(t, s); n != 3 {
					t.Fatalf("sign-in %d", n)
				}
				if lost {
					if err := os.Remove(filepath.Join(dir, "keyring")); err != nil {
						t.Fatal(err)
					}
					kw.Keyring = keyring(t, dir)
				} else if _, err := kw.Keyring.Rotate(ctx, keywrap.WorkspaceID(e.KeySpace), keywrap.PurposeCredential); err != nil {
					t.Fatal(err)
				}
				before := versions(kw, e)
				if err := use(s); !errors.Is(err, store.ErrKeyUnknown) {
					t.Fatalf("%v, want ErrKeyUnknown", err)
				}
				if got := versions(kw, e); !slices.Equal(got, before) {
					t.Fatalf("keys %v, before %v", got, before)
				}
				if s.Available() {
					t.Fatal("the store stays in use")
				}
				if err := s.CatchUp(ctx, store.Standing{Highest: 3}, true); err != nil {
					t.Fatalf("the host accepted it: %v", err)
				}
				if err := signIn(s, con1, generation(t, s), "again"); err != nil {
					t.Fatal(err)
				}
				opens(t, s, con1, "again")
			})
		}
	}
}

func TestStandingLeavesOutTheOAuthApp(t *testing.T) {
	s, _, _, _ := enrolled(t)
	if _, err := s.CommitRotated(context.Background(), store.Credential{Connection: con1, Slot: "app", Kind: store.KindApp,
		ClientID: "client", Secret: store.NewSecret([]byte("app")), Generation: generation(t, s)}, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error { _, err := tx.DeleteCredential(con1, "app"); return err }); err != nil {
		t.Fatal(err)
	}
	st, err := s.Standing()
	if err != nil || slices.ContainsFunc(st.Retired, func(o store.Order) bool { return o.Slot == "app" }) {
		t.Fatalf("%+v, %v: no order may name that slot", st, err)
	}
}

// Making the first key can stop halfway: the store is still a new one then.
func TestFirstKeyGoesOnAfterAFailure(t *testing.T) {
	for name, fail := range map[string]func(*faultyKeys, bool){
		"rotate":       func(k *faultyKeys, v bool) { k.rotate = v },
		"after rotate": func(k *faultyKeys, v bool) { k.afterRotate = v },
		"wrap":         func(k *faultyKeys, v bool) { k.wrap = v },
	} {
		t.Run(name, func(t *testing.T) {
			dir, e := t.TempDir(), enrolment()
			kw := &faultyKeys{Keyring: keyring(t, dir)}
			s := mustHeld(t, dir, kw, e)
			fail(kw, true)
			if err := s.CatchUp(context.Background(), store.Standing{}, false); !errors.Is(err, errKeys) {
				t.Fatalf("catching up: %v", err)
			}
			fail(kw, false)
			_ = s.Close()
			s = mustHeld(t, dir, kw, e)
			catchUp(t, s, 0)
			if got := versions(kw, e); len(got) != 1 {
				t.Fatalf("keys %v", got)
			}
		})
	}
}

// A pool's store without an enrolment has no hold, so opening it is what must refuse.
func TestDamagedStoreWithoutAnEnrolmentDoesntOpen(t *testing.T) {
	s, kw, dir := managed(t)
	if err := signIn(s, con1, generation(t, s), "first"); err != nil {
		t.Fatal(err)
	}
	space := s.KeySpace()
	if err := s.Damage(true, func(tx *bolt.Tx) error {
		return errors.Join(remove("meta", "store_key")(tx), number("retired", 1)(tx))
	}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	before := kw.Versions(space, keywrap.PurposeCredential)
	if _, err := openManaged(t, dir, kw); !errors.Is(err, store.ErrCorrupt) {
		t.Fatalf("%v, want ErrCorrupt", err)
	}
	if got := kw.Versions(space, keywrap.PurposeCredential); !slices.Equal(got, before) {
		t.Fatalf("keys %v, before %v", got, before)
	}
}

// An ordinary broker would take a pool's file without its format for a new one of its own.
func TestPoolFileWithoutItsFormatIsNoOrdinaryOne(t *testing.T) {
	s, kw, dir, _ := enrolled(t)
	if err := s.Damage(false, remove("meta", "format")); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kw,
		Workspace: workspace, BrokerGroup: group})
	if !errors.Is(err, store.ErrCorrupt) {
		if err == nil {
			_ = s.Close()
		}
		t.Fatalf("%v, want ErrCorrupt", err)
	}
}

// The newer file has a credential that was renewed since, under the number that the older one has too. Repeating an order that
// the store has carried out must not take that away.
func TestRepeatedOrderChangesNoKey(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	file := filepath.Join(dir, "state.db")
	kw.rotate = true
	if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
		t.Fatal(err)
	}
	copyFile(t, file, file+".old")
	kw.rotate, kw.destroy = false, true
	if err := s.DestroyRetired(context.Background()); !errors.Is(err, errKeys) {
		t.Fatal(err)
	}
	if err := signIn(s, con2, 2, "renewed"); err != nil {
		t.Fatal(err)
	}
	kw.destroy = false
	_ = s.Close()
	copyFile(t, file, file+".newer")
	copyFile(t, file+".old", file)
	s = mustHeld(t, dir, kw, e)
	catchUp(t, s, 2, upTo(con1, 1))
	before := versions(kw, e)
	if err := destroy(s, con1, 1); err != nil {
		t.Fatalf("a repeated order isn't confirmed: %v", err)
	}
	catchUp(t, s, 2, upTo(con1, 1))
	if got := versions(kw, e); !slices.Equal(got, before) {
		t.Fatalf("keys %v, before %v", got, before)
	}
	_ = s.Close()
	copyFile(t, file+".newer", file)
	s = mustHeld(t, dir, kw, e)
	catchUp(t, s, 2)
	opens(t, s, con2, "renewed")
}

// A plan is for the version after the store's key and for a retirement that the key still wraps. Any other is damage: taking
// the key it names would confirm a destruction and keep the key.
func TestPlanIsForTheNextKeyOnly(t *testing.T) {
	for _, plan := range []struct{ version, retired uint64 }{{1, 2}, {2, 2}, {4, 2}, {3, 1}} { // 2 and 1 are the store's now
		s, kw, dir, e := enrolled(t)
		kw.destroy = true
		if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
			t.Fatal(err)
		}
		kw.destroy = false
		if _, err := s.NewGeneration(); err != nil {
			t.Fatal(err)
		}
		if err := s.Update(func(tx *store.Tx) error { _, err := tx.RetireUpTo(con2, "default", 2); return err }); err != nil {
			t.Fatal(err)
		}
		if err := s.Damage(true, put("meta", "next_key", append(binary.BigEndian.AppendUint64(nil, plan.version), 0, 0, 0, 0, 0, 0, 0, byte(plan.retired), 0))); err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
		before := versions(kw, e)
		s = mustHeld(t, dir, kw, e)
		if err := s.CatchUp(context.Background(), store.Standing{Highest: 3}, false); !errors.Is(err, store.ErrCorrupt) {
			t.Errorf("plan %+v: %v, want ErrCorrupt", plan, err)
		}
		if got := versions(kw, e); !slices.Equal(got, before) {
			t.Fatalf("keys %v, before %v", got, before)
		}
	}
}

// Damage while the store is in use counts too: no key changes, and no other change writes a checksum that fits it.
func TestDamageInUseStopsKeyChanges(t *testing.T) {
	ctx := context.Background()
	for name, use := range map[string]func(*store.Store) error{
		"a pending destruction": func(s *store.Store) error { return s.DestroyRetired(ctx) },
		"a new destruction":     func(s *store.Store) error { return destroy(s, con2, 2) },
		"an order again":        func(s *store.Store) error { return s.ReplaceKey(ctx, 0) }, // was carried out before
		"a new number":          func(s *store.Store) error { _, err := s.NewGeneration(); return err },
		"catching up":           func(s *store.Store) error { return s.CatchUp(ctx, store.Standing{Highest: 2}, false) },
	} {
		t.Run(name, func(t *testing.T) {
			s, kw, _, e := enrolled(t)
			kw.destroy = true
			if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
				t.Fatal(err)
			}
			kw.destroy = false
			before := versions(kw, e)
			if err := s.Damage(false, number("generation", 7)); err != nil {
				t.Fatal(err)
			}
			if err := use(s); !errors.Is(err, store.ErrCorrupt) {
				t.Errorf("%v, want ErrCorrupt", err)
			}
			if got := versions(kw, e); !slices.Equal(got, before) {
				t.Fatalf("keys %v, before %v", got, before)
			}
			if s.Available() {
				t.Error("the store stays in use")
			}
			if _, err := s.Standing(); !errors.Is(err, store.ErrCorrupt) {
				t.Errorf("standing: %v, want ErrCorrupt", err)
			}
		})
	}
}

// A credential's row is outside the checksum, so only the last look before the destruction can notice it.
func TestDamageDuringAKeyChangeDestroysNothing(t *testing.T) {
	s, kw, _, e := enrolled(t)
	kw.made = func() {
		if err := s.Damage(false, field("credentials", row2, "gen", 1)); err != nil {
			t.Error(err)
		}
	}
	if err := destroy(s, con1, 1); !errors.Is(err, store.ErrCorrupt) {
		t.Fatalf("%v, want ErrCorrupt", err)
	}
	if got := versions(kw, e); len(got) != 2 {
		t.Fatalf("keys %v, want the old one too", got)
	}
	kw.made = nil
	hostRemovesTheRow(t, s, kw, e)
}

// The host accepts that the store's key is lost, and the change to a new one breaks off. The new key's version then has
// nothing to do with the lost one's.
func TestInterruptedChangeAfterALostKey(t *testing.T) {
	ctx := context.Background()
	word := store.Standing{Highest: 2, Retired: []store.Order{upTo(con1, 1)}}
	setup := func(t *testing.T) (*store.Store, *faultyKeys, string, store.Enrolment) {
		s, kw, dir, e := enrolled(t)
		_ = s.Close()
		kw.Keyring, kw.afterRotate = keyring(t, t.TempDir()), true
		s = mustHeld(t, dir, kw, e)
		if err := s.CatchUp(ctx, word, true); !errors.Is(err, errKeys) {
			t.Fatal(err)
		}
		kw.afterRotate = false
		return s, kw, dir, e
	}
	t.Run("goes on", func(t *testing.T) {
		s, kw, _, e := setup(t)
		if err := s.CatchUp(ctx, word, true); err != nil {
			t.Fatal(err)
		}
		if got := versions(kw, e); len(got) != 1 {
			t.Fatalf("keys %v, want one", got)
		}
		if err := signIn(s, con1, generation(t, s), "new"); err != nil {
			t.Fatal(err)
		}
		opens(t, s, con1, "new")
	})
	t.Run("the lost key is back", func(t *testing.T) {
		s, kw, dir, e := setup(t)
		kw.Keyring = keyring(t, dir)
		before := versions(kw, e)
		if err := s.CatchUp(ctx, word, false); err != nil {
			t.Fatal(err)
		}
		if got := versions(kw, e); slices.Contains(got, before[0]) {
			t.Fatalf("keys %v: the one that wrapped the destroyed credential is still there", got)
		}
		opens(t, s, con2, "secret of "+con2)
	})
}

// damagedRows are the ways con2's row can be damaged alone. They are outside the checksum.
var damagedRows = map[string]change{
	"short row":           shorten("credentials", row2),
	"an earlier sign-in":  field("credentials", row2, "gen", 1),
	"another store's key": field("credentials", row2, "kref", `{"backend":"localfile","workspace":"store_00000000000000000000000000000000","purpose":"credential","key_id":"k","version":1}`),
}

// Damage in a credential's row is noticed before a new key is made. The store stays in use, so that its host can remove it.
func TestDamagedCredentialInUseStopsKeyChanges(t *testing.T) {
	for name, damage := range damagedRows {
		t.Run(name, func(t *testing.T) {
			s, kw, _, e := enrolled(t)
			kw.destroy = true
			if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
				t.Fatal(err)
			}
			if err := signIn(s, con1, generation(t, s), "secret of "+con1); err != nil {
				t.Fatal(err)
			}
			kw.destroy = false
			if err := s.Update(func(tx *store.Tx) error { _, err := tx.RetireUpTo(con1, "default", 3); return err }); err != nil {
				t.Fatal(err)
			}
			before := versions(kw, e)
			if err := s.Damage(false, damage); err != nil {
				t.Fatal(err)
			}
			if err := s.DestroyRetired(context.Background()); !errors.Is(err, store.ErrCorrupt) {
				t.Errorf("%v, want ErrCorrupt", err)
			}
			if got := versions(kw, e); !slices.Equal(got, before) {
				t.Fatalf("keys %v, before %v", got, before)
			}
			hostRemovesTheRow(t, s, kw, e)
		})
	}
}

// A damaged row stops the confirmation of the gateway's other orders, but not the orders: what they name can't be used or
// signed in again meanwhile.
func TestCatchingUpInUseGoesOnBesideADamagedRow(t *testing.T) {
	for name, damage := range damagedRows {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, kw, _, e := enrolled(t)
			before := versions(kw, e)
			if err := s.Damage(false, damage); err != nil {
				t.Fatal(err)
			}
			late := generation(t, s)
			word := store.Standing{Highest: 5, Retired: []store.Order{upTo(con2, 1), upTo(con1, 5)}} // con2's own sign-in is 2
			if err := s.CatchUp(ctx, word, false); !errors.Is(err, store.ErrCorrupt) {
				t.Fatalf("%v, want ErrCorrupt: no order may be confirmed", err)
			}
			if !s.Available() {
				t.Fatal("the store is out of use")
			}
			gone(t, s, con1)
			if err := signIn(s, con1, late, "late"); !errors.Is(err, store.ErrRetired) {
				t.Errorf("a late sign-in: %v, want ErrRetired", err)
			}
			if err := s.View(func(tx *store.Tx) error {
				if len(tx.RawCredential(con2, "default")) == 0 {
					t.Error("the damaged row went without an order for it")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if got := versions(kw, e); !slices.Equal(got, before) {
				t.Fatalf("keys %v, before %v", got, before)
			}

			word.Retired[0] = upTo(con2, 2) // the damaged one itself
			catchUp(t, s, word.Highest, word.Retired...)
			gone(t, s, con2)
			if got := versions(kw, e); len(got) != 1 || got[0] == before[0] {
				t.Fatalf("keys %v, before %v, want a new one", got, before)
			}
		})
	}
}

// The slot's row says which sign-in it is, so an order for a credential that can't be read is carried out.
func TestOrderForADamagedRowIsCarriedOut(t *testing.T) {
	for name, damage := range damagedRows {
		t.Run(name, func(t *testing.T) {
			s, kw, _, e := enrolled(t)
			before := versions(kw, e)
			if err := s.Damage(false, damage); err != nil {
				t.Fatal(err)
			}
			if err := destroy(s, con2, 2); err != nil {
				t.Fatal(err)
			}
			gone(t, s, con2)
			opens(t, s, con1, "secret of "+con1)
			if got := versions(kw, e); len(got) != 1 || got[0] == before[0] {
				t.Fatalf("keys %v, before %v, want a new one", got, before)
			}
		})
	}
}

// A slot's row that doesn't agree with its credential any more is damage under the checksum, not a credential's row.
func TestDamagedSlotTakesTheStoreOutOfUse(t *testing.T) {
	s, kw, _, e := enrolled(t)
	if err := s.Update(func(tx *store.Tx) error { _, err := tx.RetireUpTo(con1, "default", 1); return err }); err != nil {
		t.Fatal(err)
	}
	before := versions(kw, e)
	if err := s.Damage(false, field("generations", row2, "newest", 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.DestroyRetired(context.Background()); !errors.Is(err, store.ErrCorrupt) {
		t.Fatalf("%v, want ErrCorrupt", err)
	}
	if s.Available() {
		t.Error("the store stays in use")
	}
	if got := versions(kw, e); !slices.Equal(got, before) {
		t.Fatalf("keys %v, before %v", got, before)
	}
}

// An old row that came back isn't served while its key is still there.
func TestCredentialThatItsSlotRetiredDoesntOpen(t *testing.T) {
	for name, retire := range map[string]func(*store.Store) error{
		"destroyed": func(s *store.Store) error {
			return s.Update(func(tx *store.Tx) error { _, err := tx.RetireUpTo(con2, "default", 2); return err })
		},
		"replaced": func(s *store.Store) error { return signIn(s, con2, 3, "new") },
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _, _ := enrolled(t)
			generation(t, s)
			raw := rawRow(t, s, con2)
			if err := retire(s); err != nil {
				t.Fatal(err)
			}
			if err := s.Damage(false, put("credentials", row2, raw)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Credential(context.Background(), con2, "default"); !errors.Is(err, store.ErrCorrupt) {
				t.Fatalf("%v, want ErrCorrupt", err)
			}
		})
	}
}

// After a restart the store is held and can't catch up beside the damaged row. The host removes that row and nothing else.
func TestHostRemovesADamagedRowFromAHeldStore(t *testing.T) {
	for name, damage := range damagedRows {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, kw, dir, e := enrolled(t)
			if err := s.Damage(false, damage); err != nil {
				t.Fatal(err)
			}
			_ = s.Close()
			before := versions(kw, e)
			s = mustHeld(t, dir, kw, e)
			err := s.CatchUp(ctx, store.Standing{Highest: 2, Retired: []store.Order{upTo(con1, 1)}}, true)
			if !errors.Is(err, store.ErrCorrupt) {
				t.Fatalf("%v, want ErrCorrupt", err)
			}
			if !strings.Contains(err.Error(), con2) || !strings.Contains(err.Error(), "default") {
				t.Errorf("%v: the host can't tell which credential to remove", err)
			}
			for name, want := range map[string]error{con1: store.ErrInvalid, con3: store.ErrNotFound} { // healthy, and none
				if err := s.RemoveDamaged(name, "default"); !errors.Is(err, want) {
					t.Errorf("%s: %v, want %v", name, err, want)
				}
			}
			var told []string
			s.OnGone(func(con string) { told = append(told, con) })
			if err := s.RemoveDamaged(con2, "default"); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(told, []string{con2}) {
				t.Errorf("told of %v", told)
			}
			if s.Available() {
				t.Error("the store is in use before it caught up")
			}
			if got := versions(kw, e); !slices.Equal(got, before) {
				t.Fatalf("keys %v, before %v", got, before)
			}
			if st, err := s.Standing(); err != nil || !slices.Contains(st.Retired, upTo(con2, 2)) {
				t.Errorf("standing %+v, %v, want con2 retired", st, err)
			} else if slices.Contains(st.Retired, upTo(con1, 1)) {
				t.Errorf("standing %+v: a held store took a part of the word", st)
			}
			catchUp(t, s, 2)
			gone(t, s, con2)
			opens(t, s, con1, "secret of "+con1)
			if got := versions(kw, e); len(got) != 1 || got[0] == before[0] {
				t.Fatalf("keys %v, before %v, want a new one: the row's key may open a copy of it", got, before)
			}
		})
	}
}

func TestRemovingARowMakesNoOtherDamageRight(t *testing.T) {
	for _, agree := range []bool{false, true} { // whether the checksum fits the other damage
		s, _, _, _ := enrolled(t)
		if err := s.Damage(agree, func(tx *bolt.Tx) error {
			return errors.Join(shorten("credentials", row2)(tx), number("generation", 0)(tx))
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.RemoveDamaged(con2, "default"); !errors.Is(err, store.ErrCorrupt) {
			t.Fatalf("fitting checksum %t: %v, want ErrCorrupt", agree, err)
		}
		if err := s.Damage(false, func(tx *bolt.Tx) error {
			if tx.Bucket([]byte("credentials")).Get([]byte(row2)) == nil {
				t.Error("the row went")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// The older file never had the credential, but the newer one has it under the same key, and so does every copy of that.
func TestCatchingUpDestroysWhatOnlyANewerFileHas(t *testing.T) {
	for name, tc := range map[string]struct {
		in    string // the connection of the newer file's sign-in
		known bool   // the older file has the connection
		equal bool   // the older file knows the number already
	}{
		"slot of a known connection":     {con1, true, false},
		"known number":                   {con1, true, true},
		"unknown connection":             {con3, false, false},
		"unknown connection, number too": {con3, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			s, kw, dir, e := enrolled(t)
			if tc.equal {
				generation(t, s)
			}
			file := filepath.Join(dir, "state.db")
			_ = s.Close()
			copyFile(t, file, file+".old")
			s = mustHeld(t, dir, kw, e)
			catchUp(t, s, 2)
			n := uint64(3)
			if !tc.equal {
				n = generation(t, s)
			}
			if !tc.known {
				if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(tc.in)) }); err != nil {
					t.Fatal(err)
				}
			}
			if err := signIn(s, tc.in, n, "leaving"); err != nil {
				t.Fatal(err)
			}
			raw := rawRow(t, s, tc.in)
			_ = s.Close()
			copyFile(t, file+".old", file)
			s = mustHeld(t, dir, kw, e)
			catchUp(t, s, n, upTo(tc.in, n))
			if opened, err := s.Opens(context.Background(), tc.in, "default", raw); err != nil || opened {
				t.Fatalf("the destroyed credential still opens (%v)", err)
			}
			opens(t, s, con2, "secret of "+con2)

			// Once is enough: the pool connects again and again, and always hears the same orders.
			before := versions(kw, e)
			catchUp(t, s, n, upTo(tc.in, n))
			if got := versions(kw, e); !slices.Equal(got, before) {
				t.Fatalf("keys %v, before %v", got, before)
			}
			// Another order that the store has no row for is a new one.
			catchUp(t, s, n, upTo(tc.in, n), upTo("con_dddddddddddddddddddddddddd", 1))
			if got := versions(kw, e); slices.Equal(got, before) {
				t.Fatal("a new order for an unknown connection changed no key")
			}
		})
	}
}

// Any write gives the file a new checksum. It must not give a damaged one its first that fits.
func TestWritingMakesNoDamageRight(t *testing.T) {
	s, _, dir, e := enrolled(t)
	if err := s.Update(func(tx *store.Tx) error { _, err := tx.DeleteCredential(con2, "default"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.Damage(false, field("generations", row2, "newest", 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con2)) }); !errors.Is(err, store.ErrCorrupt) {
		t.Errorf("a write: %v, want ErrCorrupt", err)
	}
	_ = s.Close()
	s = mustHeld(t, dir, keyring(t, dir), e)
	if st, err := s.Standing(); !errors.Is(err, store.ErrCorrupt) {
		t.Errorf("standing %+v, %v, want ErrCorrupt", st, err)
	}
}

// The key of an interrupted change is taken for what went before that change, and for nothing that went later: a newer
// file may have wrapped that with it. The next change breaks off too, so nothing but the store's numbers says so.
func TestTakenKeyCountsForItsOwnChangeOnly(t *testing.T) {
	ctx := context.Background()
	s, kw, _, e := enrolled(t)
	kw.afterRotate = true
	if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
		t.Fatal(err)
	}
	made := versions(kw, e)[1]
	kw.afterRotate, kw.rotate = false, true
	if err := destroy(s, con2, 2); !errors.Is(err, errKeys) {
		t.Fatalf("%v, want no third key", err)
	}
	if present, planned := s.KeyVersions(); present != 2 || planned != 3 || s.PlanIsApart() {
		t.Fatalf("key %d, planned %d, apart %t: the plan follows on the key just taken", present, planned, s.PlanIsApart())
	}
	kw.rotate = false
	if err := s.DestroyRetired(ctx); err != nil {
		t.Fatal(err)
	}
	if got := versions(kw, e); len(got) != 1 || got[0] == made {
		t.Fatalf("keys %v: the one of the first change is still there", got)
	}
}

// A destroyed credential that is back in the file goes with the same order again, or nothing would be confirmed any more. An
// older order takes no newer sign-in with it.
func TestRepeatedOrderTakesTheRowThatCameBack(t *testing.T) {
	s, kw, _, e := enrolled(t)
	raw := rawRow(t, s, con2)
	if err := destroy(s, con2, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.Damage(false, put("credentials", row2, raw)); err != nil {
		t.Fatal(err)
	}
	before := versions(kw, e)
	catchUp(t, s, 2, upTo(con2, 2))
	gone(t, s, con2)
	if got := versions(kw, e); len(got) != 1 || got[0] == before[0] {
		t.Fatalf("keys %v, before %v, want a new one", got, before)
	}
	if err := signIn(s, con2, generation(t, s), "new"); err != nil {
		t.Fatal(err)
	}
	catchUp(t, s, 3, upTo(con2, 2))
	opens(t, s, con2, "new")
}

// A key that the file can't explain says more than a damaged credential beside it: the store is held, also when the host's
// yes to a new key comes to nothing because of the credential.
func TestUnknownKeyBesideADamagedRowHoldsTheStore(t *testing.T) {
	ctx := context.Background()
	for _, yes := range []bool{false, true} {
		s, kw, _, e := enrolled(t)
		if err := s.Damage(false, damagedRows["short row"]); err != nil {
			t.Fatal(err)
		}
		if _, err := kw.Keyring.Rotate(ctx, keywrap.WorkspaceID(e.KeySpace), keywrap.PurposeCredential); err != nil {
			t.Fatal(err)
		}
		before := versions(kw, e)
		want := store.ErrKeyUnknown
		if yes {
			want = store.ErrCorrupt
		}
		if err := s.CatchUp(ctx, store.Standing{Highest: 2}, yes); !errors.Is(err, want) {
			t.Fatalf("the host's yes %t: %v, want %v", yes, err, want)
		}
		if s.Available() {
			t.Errorf("the host's yes %t: the store stays in use", yes)
		}
		if got := versions(kw, e); !slices.Equal(got, before) {
			t.Fatalf("keys %v, before %v", got, before)
		}
	}
}

func rawRow(t *testing.T, s *store.Store, con string) (raw []byte) {
	t.Helper()
	if err := s.View(func(tx *store.Tx) error { raw = tx.RawCredential(con, "default"); return nil }); err != nil {
		t.Fatal(err)
	}
	return raw
}

// The gateway knows a newer sign-in, so this file is certainly an older one, and any order in the word changes its key.
func TestOlderFileChangesItsKeyForAnyOrder(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	if err := destroy(s, con1, 1); err != nil {
		t.Fatal(err)
	}
	before := versions(kw, e)
	_ = s.Close()
	s = mustHeld(t, dir, kw, e)
	catchUp(t, s, 3)
	if got := versions(kw, e); !slices.Equal(got, before) {
		t.Fatalf("keys %v, before %v: there was no order", got, before)
	}
	catchUp(t, s, 4, upTo(con1, 1))
	if got := versions(kw, e); len(got) != 1 || got[0] == before[0] {
		t.Fatalf("keys %v, before %v, want a new one", got, before)
	}
}

// hostRemovesTheRow deletes con2's damaged credential in a store that is in use. The destruction that it stopped then ends.
func hostRemovesTheRow(t *testing.T, s *store.Store, kw *faultyKeys, e store.Enrolment) {
	t.Helper()
	if err := s.Update(func(tx *store.Tx) error { _, err := tx.DeleteCredential(con2, "default"); return err }); err != nil {
		t.Fatalf("the host can't remove the row: %v", err)
	}
	if err := s.DestroyRetired(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := versions(kw, e); len(got) != 1 {
		t.Fatalf("keys %v, want one", got)
	}
}

// The store can't tell whether it had a live order for a connection it doesn't know, so each one changes the key.
func TestLiveOrderForAnUnknownConnectionChangesTheKey(t *testing.T) {
	s, kw, _, e := enrolled(t)
	for range 2 {
		before := versions(kw, e)
		if err := destroy(s, con3, 1); err != nil {
			t.Fatal(err)
		}
		if got := versions(kw, e); len(got) != 1 || got[0] == before[0] {
			t.Fatalf("keys %v, before %v, want a new one", got, before)
		}
	}
}

// A higher number for the same unknown name is another order.
func TestOrdersForUnknownConnectionsDifferByTheirNumber(t *testing.T) {
	s, kw, _, e := enrolled(t)
	catchUp(t, s, 2, upTo(con3, 1))
	before := versions(kw, e)
	catchUp(t, s, 2, upTo(con3, 2))
	if got := versions(kw, e); len(got) != 1 || got[0] == before[0] {
		t.Fatalf("keys %v, before %v, want a new one", got, before)
	}
}

// A pool's store from before there were consents has no bucket for them, and one whose only withdrawal went with its connection
// has no row. Neither is damaged.
func TestStoreWithoutWithdrawalsOpens(t *testing.T) {
	for name, prepare := range map[string]func(*store.Store) error{
		"from before consents": func(s *store.Store) error {
			return s.Damage(false, func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte("consents")) })
		},
		"connection deleted": func(s *store.Store) error {
			const con3 = "con_cccccccccccccccccccccccccc"
			return errors.Join(
				s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con3)) }),
				s.Update(func(tx *store.Tx) error { return tx.WithdrawConsent(con3, "default", product, 2) }),
				s.Update(func(tx *store.Tx) error { return tx.DeleteRecord(con3) }))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, kw, dir, e := enrolled(t)
			if err := prepare(s); err != nil {
				t.Fatal(err)
			}
			_ = s.Close()
			s = mustHeld(t, dir, kw, e)
			catchUp(t, s, 2)
			opens(t, s, con1, "secret of "+con1)
			generation(t, s)
		})
	}
}

// The checksum of a store without withdrawals is the one from before they counted: four numbers of zero, the mark of a new
// store, and nothing for each of the four values it doesn't have. Another one would hold every store made before.
func TestChecksumWithoutWithdrawalsIsTheOldOne(t *testing.T) {
	dir := t.TempDir()
	s := mustHeld(t, dir, keyring(t, dir), enrolment())
	var old []byte
	for range 4 {
		old = append(binary.BigEndian.AppendUint64(old, 9), make([]byte, 8)...)
	}
	old = append(binary.BigEndian.AppendUint64(old, 2), 1)
	old = append(old, make([]byte, 4*8)...)
	want := sha256.Sum256(old)
	if err := s.Damage(false, func(tx *bolt.Tx) error {
		if got := tx.Bucket([]byte("meta")).Get([]byte("sum")); !bytes.Equal(got, want[:]) {
			t.Errorf("checksum %x, want %x", got, want)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
