// Package policyreplay gives `kelso policy test` and `kelso policy apply` the recent decisions to replay against a
// draft (07 Dry run; policy.ReplaySource), rebuilt from audit entries.
//
// A decision is replayed when its entry holds everything the policy decided on, so the replay decides exactly what was
// decided then: a raw request's entry carries its full class (kind, risk, effects, flow, the op or pattern and the
// candidates), its method and path or GraphQL shape, the connection, the chain, the client and the session's taint, and
// a raw request has no targets or arguments. The entry doesn't keep the principal's roles, level or app: a rule whose
// when reads them replays as for a standard principal with none. A typed op call's entry keeps neither its targets nor
// its arguments (12 Entry shape), so replaying it would report changes no call would see: it is left out. Each call
// counts once, as its last decided entry. The outcome is left empty, so policy.Store.Test compares the active
// policy with the draft on the same descriptor (an approved call's own "allow" is not a policy outcome).
package policyreplay

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/policy"
)

// Connections resolves a connection by id for a principal: *catalog.Catalog implements it.
type Connections interface {
	Connection(ctx context.Context, p core.Principal, con string) (core.ConnectionRef, error)
}

// Source is a policy.ReplaySource over the audit log.
type Source struct {
	Audit       core.AuditReader
	Connections Connections
}

var _ policy.ReplaySource = Source{}

// pageSize is the audit page Recent reads at a time (audit.MaxListLimit).
const pageSize = 1000

// Recent implements policy.ReplaySource: the raw decisions written since, at most limit of them, oldest first.
func (s Source) Recent(ctx context.Context, wsp core.WorkspaceID, since time.Time, limit int) ([]policy.Replayed, error) {
	var out []policy.Replayed
	at := map[string]int{} // call id → index in out
	var after uint64
	for len(out) < limit {
		page, err := s.Audit.List(ctx, wsp, core.AuditQuery{SinceSeq: after, Since: since, Limit: pageSize})
		if err != nil {
			return nil, err
		}
		for _, rec := range page.Items {
			after = rec.Seq
			if rec.Kind != core.AuditCall && rec.Kind != core.AuditRefusal || len(rec.Entry) == 0 {
				continue
			}
			call, d, ok := s.descriptor(ctx, wsp, audit.Body(rec))
			if !ok {
				continue
			}
			r := policy.Replayed{Seq: rec.Seq, Descriptor: d}
			if i, seen := at[call]; seen {
				out[i] = r
				continue
			}
			if len(out) == limit {
				break
			}
			at[call] = len(out)
			out = append(out, r)
		}
		if page.Complete || len(page.Items) == 0 {
			break
		}
	}
	return out, nil
}

// entry is the part of a call entry a raw decision is rebuilt from (pipeline's entry and rawFields).
type entry struct {
	Call       string `json:"call"`
	Connection string `json:"connection"`
	Connector  string `json:"connector"`
	Tier       string `json:"tier"`
	Session    string `json:"session"`
	ClientID   string `json:"client_id"`
	Chain      struct {
		IDs []string `json:"ids"`
	} `json:"chain"`
	Decision *struct {
		Taint string `json:"taint"`
	} `json:"decision"`
	Class   *class           `json:"class"`
	HTTP    *core.HTTPRef    `json:"http"`
	GraphQL *core.GraphQLRef `json:"graphql"`
}

type class struct {
	By         string   `json:"by"`
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Risk       int      `json:"risk"`
	Effects    []string `json:"effects"`
	Flow       []string `json:"flow"`
	Explicit   bool     `json:"explicit"`
	Candidates []string `json:"candidates"`
	Near       *class   `json:"near"`
}

func (c *class) op() *core.OpRef {
	if c == nil {
		return nil
	}
	op := &core.OpRef{ID: c.ID, Kind: c.Kind, Risk: c.Risk, Effects: c.Effects, Flow: c.Flow, Wire: "single", Explicit: c.Explicit,
		ClassifiedBy: c.By, Candidates: c.Candidates, Near: c.Near.op()}
	if id, v, ok := cutVersion(c.ID); ok {
		op.ID, op.Version = id, v
	}
	return op
}

// descriptor rebuilds the descriptor of a decided raw call entry; ok is false for anything else, and for an entry
// written before raw entries carried their effects and flow (the class would be guessed).
func (s Source) descriptor(ctx context.Context, wsp core.WorkspaceID, raw json.RawMessage) (string, core.Descriptor, bool) {
	var e entry
	if err := json.Unmarshal(raw, &e); err != nil || e.Call == "" || e.Decision == nil || e.Class == nil ||
		e.Class.Effects == nil || e.Class.Flow == nil || len(e.Chain.IDs) == 0 {
		return "", core.Descriptor{}, false
	}
	tier := core.Tier(e.Tier)
	if tier != core.TierHTTP && tier != core.TierGraphQL || tier == core.TierHTTP && e.HTTP == nil ||
		tier == core.TierGraphQL && e.GraphQL == nil {
		return "", core.Descriptor{}, false
	}
	chain := core.Chain{IDs: make([]core.PrincipalID, len(e.Chain.IDs))}
	for i, id := range e.Chain.IDs {
		chain.IDs[i] = core.PrincipalID(id)
	}
	leaf := chain.Leaf()
	pr := core.Principal{Workspace: wsp, ID: leaf, Kind: leaf.Kind(), Level: core.LevelStandard, Chain: chain,
		Session: core.SessionID(e.Session), ClientID: e.ClientID}
	con, err := s.Connections.Connection(ctx, pr, e.Connection)
	if err != nil {
		return "", core.Descriptor{}, false // removed, or no longer the caller's to use: nothing to decide
	}
	d := core.Descriptor{Workspace: wsp, Connection: con, Tier: tier, Action: core.ActionCall, Op: e.Class.op(), HTTP: e.HTTP,
		GraphQL: e.GraphQL, Args: map[string]any{}, Targets: map[string][]string{}, Principal: pr,
		Session: core.SessionRef{ID: pr.Session, Taint: core.Taint(e.Decision.Taint)}}
	return e.Call, d, true
}

// cutVersion splits "id@version" as the entry's class names an op.
func cutVersion(ref string) (string, int, bool) {
	i := strings.LastIndexByte(ref, '@')
	if i <= 0 {
		return "", 0, false
	}
	v, err := strconv.Atoi(ref[i+1:])
	if err != nil || v < 0 {
		return "", 0, false
	}
	return ref[:i], v, true
}
