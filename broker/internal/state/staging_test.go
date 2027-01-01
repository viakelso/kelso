package state_test

import (
	"errors"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
)

func TestStagingPolicyRefusesALockedAccountAtBothCommits(t *testing.T) {
	p := newPool(t)
	con := p.add(nil)
	p.mustSignIn(con)
	p.lock(con, state.LockOptions{Full: true})
	for _, activate := range []bool{false, true} {
		err := p.store.Update(func(tx *store.Tx) error {
			rec, _, err := tx.Record(con)
			if err != nil {
				return err
			}
			_, err = p.st.StagingPolicy(tx, rec, activate)
			return err
		})
		if !errors.Is(err, store.ErrStageAccountLimited) {
			t.Fatalf("activate=%t: %v", activate, err)
		}
	}
}

func TestStagingDoesNotCreateAnAccountLimitUntilActivation(t *testing.T) {
	p := newPool(t)
	con := p.add(nil)
	keys := p.names()
	for _, activate := range []bool{false, true} {
		if err := p.store.Update(func(tx *store.Tx) error {
			rec, _, err := tx.Record(con)
			if err != nil {
				return err
			}
			rec.Account = theAccount
			if _, err := p.st.StagingPolicy(tx, rec, activate); err != nil {
				return err
			}
			_, exists, err := tx.Limit(keys)
			if err == nil && exists != activate {
				t.Fatalf("activate=%t: limit exists=%t", activate, exists)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}
