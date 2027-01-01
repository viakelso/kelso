package browsers

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// A profile that is made while a give-up holds its host's lock waits for it, and then finds the host gone: it isn't
// attached behind the back of whoever gave the host up.
func TestAProfileWaitsForAGiveUp(t *testing.T) {
	w := testWorld(t)
	locked, release, gaveUp := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		gaveUp <- w.cfg.Tx(w.ctx, w.wsp, func(q *store.Queries) error {
			if _, err := q.BrowserHostLock(w.ctx, string(w.wsp), w.host); err != nil {
				return err
			}
			if _, err := q.BrowserHostGiveUp(w.ctx, string(w.owner.ID), time.Now(), string(w.wsp), w.host); err != nil {
				return err
			}
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked
	made := make(chan error, 1)
	go func() {
		_, err := w.s().CreateProfile(w.ctx, w.owner, Profile{Label: "late", Host: w.host, Hosts: []string{"shop.example"}})
		made <- err
	}()
	select {
	case err := <-made:
		t.Fatalf("made while the host was locked: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-gaveUp; err != nil {
		t.Fatal(err)
	}
	if err := <-made; kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("a profile on a host given up: %v", err)
	}
}
