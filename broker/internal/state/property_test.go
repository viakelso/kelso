package state_test

import (
	"context"
	"testing"

	"pgregory.net/rapid"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
)

var opPatterns = []string{"*", "github.*", "github.issue.*", "github.issue.get", "github.issue.comment.create",
	"github.repo.*", "github.repo.list", "slack.*"}

func genCeiling() *rapid.Generator[brokerlocal.Ceiling] {
	return rapid.Custom(func(t *rapid.T) brokerlocal.Ceiling {
		tier := rapid.SampledFrom([]string{brokerlocal.TierDeny, brokerlocal.TierRead, brokerlocal.TierAllow})
		c := brokerlocal.Ceiling{
			Access: rapid.SampledFrom([]string{brokerlocal.AccessRead, brokerlocal.AccessReadWrite}).Draw(t, "access"),
			Ops:    rapid.SliceOfNDistinct(rapid.SampledFrom(opPatterns), 1, 3, rapid.ID[string]).Draw(t, "ops"),
			Raw:    tier.Draw(t, "raw"),
			MCP:    tier.Draw(t, "mcp"),
			Rate: brokerlocal.Rate{RPS: rapid.UintRange(1, 50).Draw(t, "rps"), Burst: rapid.UintRange(1, 50).Draw(t, "burst"),
				Concurrency: rapid.UintRange(1, 50).Draw(t, "conc")},
		}
		if rapid.Bool().Draw(t, "roots") {
			c.RootPrincipals = rapid.SliceOfNDistinct(rapid.SampledFrom([]string{
				"usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"}), 1, 2, rapid.ID[string]).Draw(t, "root")
		}
		return c
	})
}

// Property: whatever the gateway proposes, a connection created over the tunnel is never wider than the creation
// cap, and a NARROW the broker applies never widens the stored record. A refused proposal changes nothing.
func TestPropertyTunnelNeverWidens(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := 0
	rapid.Check(t, func(rt *rapid.T) {
		n++
		cap := genCeiling().Draw(rt, "cap")
		if err := e.st.LocalApplySettings(ctx, brokerlocal.BrokerSettings{V: 1, CreationCap: cap, MaxInflight: 32}); err != nil {
			rt.Fatal(err)
		}
		id := "con_" + string(rune('a'+n%26)) + "aaaaaaaaaaaaaaaaaaaaaaaa" + string(rune('a'+(n/26)%26))
		o := e.create(e.githubRecord(id, genCeiling().Draw(rt, "proposal")))
		rec, ok, err := e.st.Record(id)
		if err != nil {
			rt.Fatal(err)
		}
		if o.GetStatus() == brokerlocal.OutcomeRefused {
			if ok {
				rt.Fatal("a refused create was stored")
			}
			return
		}
		if narrower, field := brokerlocal.CeilingNarrowing(cap, rec.Ceiling); !narrower {
			rt.Fatalf("created ceiling wider than the cap in %s", field)
		}
		next := rec
		next.Ceiling = genCeiling().Draw(rt, "narrow")
		next.Status = rapid.SampledFrom([]string{brokerlocal.StatusActive, brokerlocal.StatusDisabled}).Draw(rt, "status")
		o = e.st.Apply(ctx, &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindNarrow, ConnectionId: id,
			Object: marshal(t, next)})
		after, _, _ := e.st.Record(id)
		if narrower, field := brokerlocal.IsNarrowing(rec, after); !narrower {
			rt.Fatalf("narrow widened %s (outcome %s)", field, o.GetStatus())
		}
		if o.GetStatus() == brokerlocal.OutcomeRefused && string(marshal(t, after)) != string(marshal(t, rec)) {
			rt.Fatal("a refused narrow changed the record")
		}
	})
	if _, _, err := e.st.VerifyChangeLog(idPub); err != nil {
		t.Fatal(err)
	}
}

// FuzzApply feeds arbitrary proposals to Apply: no panic, every proposal gets a well-formed answer, and nothing the
// tunnel creates is wider than the creation cap.
func FuzzApply(f *testing.F) {
	e := newEnv(f)
	f.Add(int32(1), conA, "", marshal(f, e.githubRecord(conA, wide())), []byte(nil))
	f.Add(int32(2), conA, "", marshal(f, e.githubRecord(conA, brokerlocal.DefaultCreationCap())), []byte(nil))
	f.Add(int32(3), "", "", marshal(f, brokerlocal.BrokerSettings{V: 1, CreationCap: wide(), MaxInflight: 1}), []byte(nil))
	f.Add(int32(4), conA, "default", []byte(nil), []byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, kind int32, con, slot string, object, sealed []byte) {
		o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(),
			Kind: brokerv1.ChangeProposal_Kind(kind), ConnectionId: con, Slot: slot, Object: object, Sealed: sealed})
		if o == nil {
			return // a held credential change
		}
		switch o.GetStatus() {
		case brokerlocal.OutcomeRefused:
			if o.GetCode() == "" {
				t.Fatal("refusal without a code")
			}
		case brokerlocal.OutcomeApplied, brokerlocal.OutcomeClipped:
			if o.GetKind() == state.KindCreate {
				rec, ok, err := e.st.Record(con)
				st, _ := e.st.Settings()
				if err != nil || !ok {
					t.Fatal("applied create not stored")
				}
				if narrower, _ := brokerlocal.CeilingNarrowing(st.CreationCap, rec.Ceiling); !narrower {
					t.Fatal("created wider than the cap")
				}
			}
		default:
			t.Fatalf("status %q", o.GetStatus())
		}
	})
}
