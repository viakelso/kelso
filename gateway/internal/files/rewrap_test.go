package files_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// The re-wrap job over real file handles (ADR-0053): a live handle's sealed input moves onto the new file-handle KEK
// with the same associated data, still opens for its call after the old version is retired, and a handle copied to
// another call still doesn't. An expired handle isn't moved and doesn't hold up the retirement.
func TestRewrapFileHandles(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	live := e.create(t, "", 10*time.Minute)
	expired := e.create(t, "", time.Minute)
	e.clock.Advance(2 * time.Minute)
	sealedOf := func(id string) []byte {
		t.Helper()
		var b []byte
		if err := e.st.WithWorkspace(ctx, ids.WorkspaceID(e.wsp), func(q *store.Queries) error {
			rows, err := q.FileHandleLock(ctx, string(e.wsp), id)
			if err != nil || len(rows) != 1 {
				return fmt.Errorf("handle %s: %d rows, %w", id, len(rows), err)
			}
			b = rows[0].InputSealed
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return b
	}
	before := sealedOf(string(live.ID))
	if _, err := rewrap.Start(ctx, e.st, e.km, e.wsp, keywrap.PurposeFileHandle, e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	r, err := rewrap.New(rewrap.Config{Store: e.st, Keys: e.km, Sources: []rewrap.Source{files.HandleKeys{}}, Clock: e.clock, Grace: -1})
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := r.Run(ctx, e.wsp, 0)
	if err != nil || len(jobs) != 1 || jobs[0].State != rewrap.StateRetired || jobs[0].Moved != 1 {
		t.Fatalf("jobs: %+v %v", jobs, err)
	}
	ks, err := e.km.Keys(ctx, ids.WorkspaceID(e.wsp), keywrap.PurposeFileHandle)
	if err != nil || len(ks) != 2 || ks[0].Status != keys.StatusDisabled || ks[1].Status != keys.StatusActive {
		t.Fatalf("file-handle keys after the job: %+v %v", ks, err)
	}
	after := sealedOf(string(live.ID))
	var moved struct {
		K string `json:"k"`
	}
	if err := json.Unmarshal(after, &moved); err != nil || bytes.Equal(before, after) || moved.K != keys.FormatRef(ks[1].Ref) {
		t.Fatalf("the live handle wasn't moved: %s", after)
	}
	pt, err := e.h.Open(ctx, e.wsp, "call_1", after)
	if err != nil || !bytes.Contains(pt, []byte("CANARY-INPUT")) {
		t.Fatalf("the moved handle doesn't open: %v", err)
	}
	if _, err := e.h.Open(ctx, e.wsp, "call_2", after); err == nil {
		t.Fatal("the moved handle opens for another call: the associated data was lost")
	}
	if _, err := e.h.Open(ctx, e.wsp, "call_1", before); err == nil {
		t.Fatal("the copy under the retired version still opens")
	}
	if _, err := e.h.Open(ctx, e.wsp, "call_1", sealedOf(string(expired.ID))); err == nil {
		t.Fatal("the expired handle, left under the retired version, still opens")
	}
}

// The re-wrap job over a live stage (ADR-0053): its data key moves onto the new file-handle KEK, and the stage still
// opens (its facts, its sealed name and its bytes) after the old version is retired.
func TestRewrapFileStages(t *testing.T) {
	e, s := stagesEnv(t)
	ctx := context.Background()
	body := bytes.Repeat([]byte("staged line\n"), 100)
	f, err := s.Create(ctx, e.wsp, core.StageSpec{Chain: chainA, Name: "keep.txt", Declared: "text/plain"}, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rewrap.Start(ctx, e.st, e.km, e.wsp, keywrap.PurposeFileHandle, e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	r, err := rewrap.New(rewrap.Config{Store: e.st, Keys: e.km, Sources: []rewrap.Source{files.StageKeys{}}, Clock: e.clock, Grace: -1})
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := r.Run(ctx, e.wsp, 0)
	if err != nil || len(jobs) != 1 || jobs[0].State != rewrap.StateRetired || jobs[0].Moved != 1 {
		t.Fatalf("jobs: %+v %v", jobs, err)
	}
	got, err := s.Facts(ctx, e.wsp, f.ID, chainA, "", "")
	if err != nil || got.Name != "keep.txt" || got.SHA256 != f.SHA256 {
		t.Fatalf("facts after the re-wrap: %+v %v", got, err)
	}
	if err := s.Bind(ctx, e.wsp, f.ID, "call_1", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if b, err := readAll(t, s, e, f.ID, "call_1"); err != nil || !bytes.Equal(b, body) {
		t.Fatalf("bytes after the re-wrap: %v", err)
	}
}
