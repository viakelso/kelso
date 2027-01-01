package approvals_test

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/mcpwire"
)

func TestServiceQuestionKeysRewrapEveryPrivateRecordAndKeepTheSelectedAnswer(t *testing.T) {
	w, h := serviceWorld(t)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	st, err := w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &zero}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.svc.Decide(w.ctx, w.owner, w.evidence(w.owner, w.ownerKey, st, []core.ApprovalID{a.ID}, webauthntest.Options{})); err != nil {
		t.Fatal(err)
	}
	key, err := w.keys.RotateKEK(w.ctx, w.wsp, keywrap.PurposeData)
	if err != nil {
		t.Fatal(err)
	}
	keep := keys.FormatRef(key.Ref)
	for _, source := range []rewrap.Source{approvals.ServiceCallKeys{}, approvals.ServiceQuestionKeys{}, approvals.ServiceAnswerKeys{}} {
		err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			ctx := store.Join(w.ctx, q)
			items, err := source.Scan(ctx, q, w.wsp, keep, "", 100, w.clock.Now())
			if err != nil {
				return err
			}
			if len(items) != 1 {
				t.Fatalf("%s: expected one private record, got %d", source.Name(), len(items))
			}
			for _, item := range items {
				to, moved, err := w.keys.RewrapDEKIn(ctx, q, w.wsp, keywrap.PurposeData, item.Wrapped, item.AAD)
				if err != nil {
					return err
				}
				if !moved {
					t.Fatal("old private record was not rewrapped")
				}
				ok, err := source.Swap(ctx, q, w.wsp, item, to)
				if err != nil {
					return err
				}
				if !ok {
					t.Fatal("private record changed during test rewrap")
				}
				again, err := source.Swap(ctx, q, w.wsp, item, to)
				if err != nil {
					return err
				}
				if again {
					t.Fatal("stale rewrap replaced a newer data key")
				}
			}
			left, err := source.Left(ctx, q, w.wsp, keep, w.clock.Now())
			if left != 0 {
				t.Fatal("private data key was left behind")
			}
			return err
		})
		if err != nil {
			t.Fatal(source.Name(), err)
		}
	}
	cl, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	reply, err := mcpwire.ReadReply(cl.Reply)
	if err != nil || len(reply.Answers) != 1 || reply.Answers[0].Choice == nil || *reply.Answers[0].Choice != zero {
		t.Fatal("rotation changed the confirmed choice", err)
	}
}
