package tunnelhub_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// What the caller checks in the join token's transaction decides: refused there, the token is not made and no broker
// can join with it.
func TestAJoinTokenTheCallerRefusesIsNotMade(t *testing.T) {
	w := newWorld(t)
	no := kelso.New(problem.LevelRequired, "no")
	asked := false
	_, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour, func(*store.Queries) error {
		asked = true
		return no
	})
	if !asked || kelso.CodeOf(err) != problem.LevelRequired {
		t.Fatalf("asked %v: %v", asked, err)
	}
	w.q(func(q *store.Queries) error {
		rows, err := q.JoinTokensInUse(w.ctx, string(w.wsp), time.Now())
		if err == nil && len(rows) != 0 {
			t.Errorf("%d join tokens", len(rows))
		}
		return err
	})
}
