package authn_test

import (
	"context"
	"encoding/base64"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// Requests with a web session, or with a made-up cookie, don't wait among the sign-ins, whose line they would fill. A
// cookie that no session can have doesn't wait at all.
func TestWebSessionsDontWaitAmongSignIns(t *testing.T) {
	w := newWorld(t)
	made := w.mustEnrol()
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	idn, err := store.OpenIdentity(ctx, w.db.IdentityDSN, w.db.IdentitySchema, store.Options{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	cfg := w.config(true)
	cfg.Identity = idn
	if w.svc, err = authn.New(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := w.auth(made.Cookie); err != nil { // reads what is read once
		t.Fatal(err)
	}
	w.clock.Advance(time.Minute) // the next request moves the idle expiry
	held, release := make(chan struct{}), make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free)
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := idn.WithIdentityFor(ctx, "wsp_other", func(*identitydb.Queries) error { close(held); <-release; return nil }); err != nil {
			t.Error(err)
		}
	})
	<-held
	for _, cookie := range []string{"not-a-session", made.Cookie + "A", made.Cookie[1:] + "!"} {
		if _, err := w.auth(cookie); kelso.CodeOf(err) != problem.Unauthenticated {
			t.Fatalf("a cookie no session can have: %v", err)
		}
	}
	wg.Go(func() {
		if _, err := w.auth(made.Cookie); err != nil {
			t.Error(err)
		}
	})
	wg.Go(func() {
		if _, err := w.auth(base64.RawURLEncoding.EncodeToString(make([]byte, 32))); kelso.CodeOf(err) != problem.Unauthenticated {
			t.Errorf("a made-up cookie: %v", err)
		}
	})
	for idn.Waiting()["web session"] != 2 {
		if ctx.Err() != nil {
			t.Fatalf("the lookups of two cookies don't wait in their line: %v", idn.Waiting())
		}
		time.Sleep(time.Millisecond)
	}
	free()
	wg.Wait()
}
