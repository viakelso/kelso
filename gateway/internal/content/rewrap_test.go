package content_test

import (
	"bytes"
	"testing"

	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/keywrap"
)

// The re-wrap job over real withheld values (ADR-0053): a value's data key moves onto the new data KEK with the same
// associated data, and the value still opens after the old version is retired; the copy of the row as it was, under
// the retired version, no longer does.
func TestRewrapWithheldValues(t *testing.T) {
	w := newWorld(t)
	id := w.withhold(w.agent, "CANARY-WITHHELD-BODY")
	before, ok := w.item(id)
	if !ok {
		t.Fatal("no withheld row")
	}
	var want []byte
	w.tx(func(q *store.Queries) error {
		var err error
		want, err = w.svc.Open(w.ctx, q, w.wsp, before)
		return err
	})
	if len(want) == 0 {
		t.Fatal("the value doesn't open before the rotation")
	}
	if _, err := rewrap.Start(w.ctx, w.st, w.keys, w.wsp, keywrap.PurposeData, w.clock.Now()); err != nil {
		t.Fatal(err)
	}
	r, err := rewrap.New(rewrap.Config{Store: w.st, Keys: w.keys, Clock: w.clock, Grace: -1,
		Sources: []rewrap.Source{content.ValueKeys{}, approvals.InputKeys{}, tunnelhub.CAKeys{}}})
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := r.Run(w.ctx, w.wsp, 0)
	if err != nil || len(jobs) != 1 || jobs[0].State != rewrap.StateRetired || jobs[0].Moved < 1 {
		t.Fatalf("jobs: %+v %v", jobs, err)
	}
	ks, err := w.keys.Keys(w.ctx, ids.WorkspaceID(w.wsp), keywrap.PurposeData)
	if err != nil || len(ks) != 2 || ks[0].Status != keys.StatusDisabled {
		t.Fatalf("data keys after the job: %+v %v", ks, err)
	}
	after, _ := w.item(id)
	if after.ValueKref != keys.FormatRef(ks[1].Ref) || !bytes.Equal(after.ValueEnc, before.ValueEnc) {
		t.Fatalf("the value wasn't moved, or its ciphertext changed: %s", after.ValueKref)
	}
	w.tx(func(q *store.Queries) error {
		pt, err := w.svc.Open(w.ctx, q, w.wsp, after)
		if err != nil || !bytes.Equal(pt, want) {
			t.Fatalf("the moved value doesn't open to the same plaintext: %v", err)
		}
		if _, err := w.svc.Open(w.ctx, q, w.wsp, before); err == nil {
			t.Fatal("the row as it was, under the retired version, still opens")
		}
		moved := after
		moved.Path += ".x" // the associated data binds the path: a value moved to another field doesn't open
		if _, err := w.svc.Open(w.ctx, q, w.wsp, moved); err == nil {
			t.Fatal("the moved value opens under another path: the associated data was lost")
		}
		return nil
	})
}
