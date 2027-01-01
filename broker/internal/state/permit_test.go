package state_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
)

// A streamed event asks without opening the credential. The answer follows a withdrawal, a new credential and a deleted one at
// once, although what the credential says is kept.
func TestPermitSlotFollowsTheCredential(t *testing.T) {
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		ask := func(when string, may bool, whom ...string) {
			t.Helper()
			err := e.st.PermitSlot(context.Background(), conA, "default", whom, appuse.UseFor(false, nil))
			if may != (err == nil) {
				t.Errorf("%s, %q: %v, want permitted %v", when, whom, err, may)
			}
			if err != nil && (state.Code(err) != grant.RefusalUseNotPermitted || state.ReasonOf(err) != string(appuse.NotAuthorizedForConsumer)) {
				t.Errorf("%s, %q: refused with %v", when, whom, err)
			}
		}
		ask("no credential", true, grant.ConsumerPrograms)
		e.paste(tokenA)
		ask("pasted", true, grant.ConsumerPrograms)
		withdrawAll(t, st, plannerProduct)
		ask("the product withdrawn", false, "app_1")
		ask("the product withdrawn", true, grant.ConsumerPrograms)
		ask("the product withdrawn, one request for both", true, "app_1", grant.ConsumerPrograms)
		ask("the product withdrawn", false) // somebody unknown can be that product
		withdrawAll(t, st, store.Workspace)
		ask("the workspace withdrawn too", false, grant.ConsumerPrograms)
		ask("the workspace withdrawn too, both", false, "app_1", grant.ConsumerPrograms)
		remove := func() {
			t.Helper()
			if err := e.st.LocalDeleteCredential(context.Background(), conA, "default"); err != nil {
				t.Fatal(err)
			}
		}
		remove()
		ask("deleted after the withdrawals", false, grant.ConsumerPrograms)
		ask("deleted after the withdrawals", false, "app_1")
		e.paste(tokenB)
		ask("pasted anew", true, grant.ConsumerPrograms)
		remove()
		ask("deleted after the new one", true, grant.ConsumerPrograms)
		e.signedIn(st, nil, nil, plannerProduct)
		ask("signed in for the product", true, "app_1")
		ask("signed in for the product", false, grant.ConsumerPrograms)
	})
}
