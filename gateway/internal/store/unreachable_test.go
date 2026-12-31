package store_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// A passkey that is registered while the account is being removed keeps it: the removal waits for that transaction and looks again.
func TestAPasskeyJustBeforeTheRemovalKeepsTheAccount(t *testing.T) {
	db, _ := open(t, 1)
	idn, err := store.OpenIdentity(t.Context(), db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer idn.Close()
	fix := team.New(t, db)
	acc := fix.Account("a")
	if n, err := idn.CountUnreachable(t.Context(), time.Hour); err != nil || n != 1 {
		t.Fatalf("found %d, %v", n, err)
	}
	fix.Exec(`UPDATE ` + fix.Ident("unreachable_accounts") + ` SET waited = '30 days'`)

	tx, err := db.Admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := tx.Exec(t.Context(), `INSERT INTO `+fix.Ident("account_passkeys")+` (id, account_id, credential_id, public_key, alg, provenance)
		VALUES ('pk_a', $1, '\x01', '\x01', -7, 'account')`, acc); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		removed bool
		err     error
	}
	done := make(chan answer, 1)
	go func() {
		removed, err := idn.RemoveUnreachable(t.Context(), acc, 30*24*time.Hour, store.HomeEntry{})
		done <- answer{removed, err}
	}()
	for deadline := time.Now().Add(20 * time.Second); !storetest.WaitsForLock(t, db); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the removal doesn't wait for the registration")
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a := <-done; a.removed || a.err != nil {
		t.Fatalf("removed %v, %v", a.removed, a.err)
	}
	if fix.Count(`SELECT count(*) FROM `+fix.Ident("accounts")+` WHERE id = $1`, acc) != 1 {
		t.Fatal("the account is gone")
	}
}

// Two gateways that look at once count no time twice, whichever of them ends last: the one that began first knows only the earlier
// time, and must not write it over the later one.
func TestTwoLooksAtOnceCountTheTimeOnce(t *testing.T) {
	for name, firstEndsLast := range map[string]bool{"the first ends last": true, "one after the other": false} {
		t.Run(name, func(t *testing.T) {
			db, _ := open(t, 1)
			idn, err := store.OpenIdentity(t.Context(), db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 3})
			if err != nil {
				t.Fatal(err)
			}
			defer idn.Close()
			fix := team.New(t, db)
			fix.Account("a")
			look := func(meanwhile func() error) error {
				return idn.WithIdentity(t.Context(), func(q *identitydb.Queries) error {
					if _, err := q.ForgetReachable(t.Context()); err != nil {
						return err
					}
					other := make(chan error, 1)
					go func() { other <- meanwhile() }() // another gateway: a goroutine may hold one transaction only
					if err := <-other; err != nil {
						return err
					}
					if err := q.CountUnreachable(t.Context(), 3600); err != nil {
						return err
					}
					_, err := q.FindUnreachable(t.Context())
					return err
				})
			}
			alone := func() error { return look(func() error { return nil }) }
			second := func() error {
				time.Sleep(100 * time.Millisecond)
				return alone()
			}
			looks := []func() error{alone}
			for range 3 {
				if firstEndsLast {
					looks = append(looks, func() error { return look(second) })
				} else {
					looks = append(looks, alone, second)
				}
			}
			for _, l := range append(looks, alone) {
				if err := l(); err != nil {
					t.Fatal(err)
				}
			}
			const col = `SELECT extract(epoch FROM waited - (seen_at - since))::float8 FROM `
			if more := fix.Scalar(col + fix.Ident("unreachable_accounts")).(float64); more > 0.001 || more < -0.001 {
				t.Fatalf("counted %.3f s more than have passed", more)
			}
		})
	}
}
