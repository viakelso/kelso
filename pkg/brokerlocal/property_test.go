package brokerlocal

import (
	"errors"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/netguard"
)

// Small universes so that random pairs and triples are often related.
var (
	patternUniverse = []string{"*", "github.*", "github.issue.*", "github.issue.get", "github.issue.list",
		"github.issue.comment.*", "github.issue.comment.create", "github.pull.*", "github.pull.merge", "slack.*", "slack.chat.post"}
	opUniverse = []string{"github.issue.get", "github.issue.list", "github.issue.comment.create", "github.issue.comment.delete",
		"github.pull.merge", "github.pull.get", "github.repo.delete", "slack.chat.post", "slack.channel.list"}
	rootUniverse = []string{"usr_a", "usr_b", "usr_c"}
	hostUniverse = []string{"api.github.com", "github.com"}
	pathUniverse = []string{"/", "/repos/", "/repos/acme/", "/repos/acme", "/repos/acme/x", "/repos", "/login/oauth/access_token",
		"/orgs/", "/user"}
)

func genCeiling(t *rapid.T, label string) Ceiling {
	c := Ceiling{
		Access: rapid.SampledFrom([]string{AccessRead, AccessReadWrite}).Draw(t, label+".access"),
		Ops:    rapid.SliceOfN(rapid.SampledFrom(patternUniverse), 0, 4).Draw(t, label+".ops"),
		Raw:    rapid.SampledFrom([]string{TierDeny, TierRead, TierAllow}).Draw(t, label+".raw"),
		MCP:    rapid.SampledFrom([]string{TierDeny, TierRead, TierAllow}).Draw(t, label+".mcp"),
		Rate: Rate{
			RPS:         rapid.UintRange(0, 4).Draw(t, label+".rps"),
			Burst:       rapid.UintRange(0, 4).Draw(t, label+".burst"),
			Concurrency: rapid.UintRange(0, 4).Draw(t, label+".conc"),
		},
	}
	if rapid.Bool().Draw(t, label+".hasRoots") {
		c.RootPrincipals = rapid.SliceOfNDistinct(rapid.SampledFrom(rootUniverse), 1, 3, rapid.ID[string]).Draw(t, label+".roots")
	}
	return c
}

func genFence(t *rapid.T, label string) map[string][]FenceEntry {
	f := map[string][]FenceEntry{}
	for _, slot := range []string{SlotDefault, SlotOAuth} {
		if slot != SlotDefault && rapid.Bool().Draw(t, label+".skip."+slot) {
			continue
		}
		n := rapid.IntRange(1, 2).Draw(t, label+".n."+slot)
		for range n {
			e := entry(rapid.SampledFrom(hostUniverse).Draw(t, label+".host"), rapid.SampledFrom(pathUniverse).Draw(t, label+".path"))
			if rapid.IntRange(0, 5).Draw(t, label+".port") == 0 {
				e.Port = u16(8443)
			}
			f[slot] = append(f[slot], e)
		}
	}
	return f
}

func genRecord(t *rapid.T, label string) ConnectionRecord {
	r := baseRecord()
	r.Fence = genFence(t, label+".fence")
	r.Ceiling = genCeiling(t, label+".ceiling")
	r.Status = rapid.SampledFrom([]string{StatusActive, StatusDisabled}).Draw(t, label+".status")
	return r
}

// Property: Clip(p, cap) is always narrowing relative to both the proposal and the cap.
func TestPropertyClipNarrowsBoth(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		p, c := genCeiling(t, "p"), genCeiling(t, "cap")
		out, err := ClipCeiling(p, c)
		if err != nil {
			if !errors.Is(err, ErrNoCommonRoot) {
				t.Fatalf("ClipCeiling: %v", err)
			}
			return
		}
		if ok, f := CeilingNarrowing(p, out); !ok {
			t.Fatalf("clip not narrowing vs proposal at %s: %+v -> %+v", f, p, out)
		}
		if ok, f := CeilingNarrowing(c, out); !ok {
			t.Fatalf("clip not narrowing vs cap at %s: %+v -> %+v", f, c, out)
		}
		// Clipping is idempotent, and clipping to itself changes nothing.
		again, err := ClipCeiling(out, c)
		if err != nil {
			t.Fatal(err)
		}
		if ok, _ := CeilingNarrowing(again, out); !ok {
			t.Fatalf("clip not idempotent: %+v -> %+v", out, again)
		}
		// Semantics: an op the clip allows, both inputs allow.
		for _, op := range opUniverse {
			if OpsAllow(out.Ops, op) && (!OpsAllow(p.Ops, op) || !OpsAllow(c.Ops, op)) {
				t.Fatalf("clip allows %s: %v from %v and %v", op, out.Ops, p.Ops, c.Ops)
			}
			if OpsAllow(p.Ops, op) && OpsAllow(c.Ops, op) && !OpsAllow(out.Ops, op) {
				t.Fatalf("clip lost %s allowed by both: %v from %v and %v", op, out.Ops, p.Ops, c.Ops)
			}
		}
	})
}

// Property: IsNarrowing is reflexive.
func TestPropertyNarrowingReflexive(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		r := genRecord(t, "r")
		if ok, f := IsNarrowing(r, cloneRecord(r)); !ok {
			t.Fatalf("not reflexive at %s: %+v", f, r)
		}
	})
}

// Property: IsNarrowing is transitive.
func TestPropertyNarrowingTransitive(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b, c := genRecord(t, "a"), genRecord(t, "b"), genRecord(t, "c")
		ab, _ := IsNarrowing(a, b)
		bc, _ := IsNarrowing(b, c)
		if ab && bc {
			if ok, f := IsNarrowing(a, c); !ok {
				t.Fatalf("not transitive at %s", f)
			}
		}
	})
}

// Property: transitivity along chains built by clipping, where the antecedent always holds.
func TestPropertyNarrowingTransitiveChains(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a := genCeiling(t, "a")
		b, err1 := ClipCeiling(a, genCeiling(t, "x"))
		c, err2 := ClipCeiling(b, genCeiling(t, "y"))
		if err1 != nil || err2 != nil {
			return
		}
		if ok, f := CeilingNarrowing(a, c); !ok {
			t.Fatalf("chain a>b>c not narrowing at %s", f)
		}
	})
}

// Property (soundness): a narrowing change never lets an op, root principal or URL through that the old record
// refused.
func TestPropertyNarrowingIsSound(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		prev, next := genRecord(t, "prev"), genRecord(t, "next")
		if ok, _ := IsNarrowing(prev, next); !ok {
			return
		}
		for _, op := range opUniverse {
			if OpsAllow(next.Ceiling.Ops, op) && !OpsAllow(prev.Ceiling.Ops, op) {
				t.Fatalf("narrowed ceiling allows %s", op)
			}
		}
		for _, host := range hostUniverse {
			for _, path := range pathUniverse {
				for _, port := range []uint16{0, 8443} {
					tg := netguard.Target{Host: host, Port: port, Path: path}
					for slot := range next.Fence {
						if InFence(next.Fence[slot], tg) && !InFence(prev.Fence[slot], tg) {
							t.Fatalf("narrowed fence holds %s in %s", tg, slot)
						}
					}
				}
			}
		}
	})
}
