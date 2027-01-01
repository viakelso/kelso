package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// Kept items (09 Items kelso keeps alive; pkg/manifest keep.go). A successful call of an op whose manifest declares
// keep records the item its output names (kept_items) in the transaction of its audit entry; the keeper
// (gateway/internal/keeper) renews it through Renew. A call of an op declaring unkeep drops the item its input names,
// after it succeeds or when its execution finds the item gone (not_found).
//
// An outbox covers what that transaction can miss (the gateway stops after the service made the item, or the audit
// entry fails): before asking the service, op code commits a tentative record (kit.Tentative) in a transaction of
// its own. A keep op's is a tentative item (TentativeItem: the renew op's input, without the id the service has yet
// to give, renewed TentativeWait later); a renewal's fields are pended on the item it renews (its input gains
// them). The call's success replaces them with the item; otherwise the keeper's renewal of the record finds the item
// by them, or drops a tentative item found absent twice running.

// KeepStore records and drops kept items. Keep and Unkeep run in a call's transaction, Tentative and Pend each in a
// transaction of its own. *keeper.Store implements it; without one (Config.Keeps nil) nothing is kept.
type KeepStore interface {
	Keep(ctx context.Context, q *store.Queries, it store.KeptPutParams) error
	// Renewed notes on an item the call that renewed it, before Keep records what the call made. A workspace that is being
	// deleted takes only the items of calls it knows, and the renewed draft has a new id and a new call.
	Renewed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, op, item string, call core.CallID) error
	// Unkeep drops an item whose recorded input holds match (nil: any).
	Unkeep(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, op, item string, match json.RawMessage) error
	// Taken is Unkeep for an item that a caller's call took away at the service, or found gone there. One that a renewal is at
	// work on stays, because the renewal may have made a copy.
	Taken(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, op, item string, match json.RawMessage) error
	// Tentative records a tentative item.
	Tentative(ctx context.Context, wsp core.WorkspaceID, it store.KeptPutParams) error
	// Retract drops a tentative item.
	Retract(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, op, item string) error
	// Pend merges fields into the input of the item renewed while that input is still was (the one the renewal
	// read); an error when the item is no longer kept or another renewal pended meanwhile.
	Pend(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, op, item string, was, fields json.RawMessage) error
}

// TentativeWait is how long after a tentative item is recorded the keeper first looks for it, and how long after
// it is found absent it looks again (the second absence drops it): a few minutes, long enough for the call that
// recorded it to finish and replace it, short enough that a draft whose answer was lost is kept soon.
const TentativeWait = 5 * time.Minute

// tentativePrefix starts a tentative item's key: no service id has a colon after it (a Slack scheduled message's id
// is Q and alphanumerics).
const tentativePrefix = "tentative:"

// TentativeItem is the key of the tentative item call records.
func TentativeItem(call core.CallID) string { return tentativePrefix + string(call) }

// IsTentative reports whether item is a tentative item's key (TentativeItem).
func IsTentative(item string) bool { return strings.HasPrefix(item, tentativePrefix) }

// KeeperRule is the decision rule of a renewal the keeper runs: the item was made under the policy, and renewing it
// keeps it as it was made, so the keeper doesn't ask the policy again (an owner who wants it gone deletes it).
const KeeperRule = "kelso.keeper"

// Renewal is one renewal of a kept item.
type Renewal struct {
	// Principal renews: the creating requester while its lineage holds, else the keeper principal (keeper package),
	// rooted at the creator's chain root.
	Principal  core.Principal
	Connection core.ConnectionID
	Op         string          // the renew op's id
	Item       string          // the kept item's key: its id, or a TentativeItem
	Input      json.RawMessage // its input, as kept
	// Chain, Family and Consumer are the creating requester's, kept for the renewed item.
	Chain    []string
	Family   *string
	Consumer string
}

// RenewResult is what a renewal did.
type RenewResult struct {
	Response CallResponse
	// Executed reports that the call reached its execution: a not_found error then means the item is gone (and the
	// item was dropped with it; Gone).
	Executed bool
	// Released is the reason the renew op gave for releasing the item instead of renewing it (manifest
	// keep.released: the service says it is no longer kelso's to keep); the item was dropped. "" otherwise.
	Released string
	// Gone is of an end op: the service had the item, or a part of it, no more, so nobody knows whether it acted on it. What was
	// still there is ended.
	Gone bool
}

// Renew runs one renewal: the renew op is resolved and described for the principal (steps 2 to 4), decided allowed
// by KeeperRule instead of the policy, and run through steps 7 to 12 like any call, under the ordinary grants. Only
// an op that renews through itself (keep.renew) runs here.
func (p *Pipeline) Renew(ctx context.Context, rn Renewal) (RenewResult, error) {
	r := &run{p: p, call: core.CallID(ids.New(ids.PrefixCall)), pr: rn.Principal, input: rn.Input, renewal: &rn}
	ctx = core.WithRenewal(r.with(ctx))
	if err := r.renew1to5(ctx, rn); err != nil {
		return RenewResult{}, r.refuse(ctx, err)
	}
	resp, err := r.execute(ctx, core.RunRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, Def: r.def,
		Op: r.op, Input: r.input, DH: r.dh})
	return RenewResult{Response: resp, Executed: true, Released: r.released}, err
}

// End ends one kept item at the service (manifest keep.end) of a connection the gateway has stopped or removed: rn is as
// for Renew, Op still the renew op. It is decided by KeeperRule and run and audited like a renewal; it needs the broker
// to hold the connection's credential still. An item the end op releases (keep.released: a person made it act sooner)
// stays at the service, and its record until the keeper has told somebody.
func (p *Pipeline) End(ctx context.Context, rn Renewal) (RenewResult, error) {
	r := &run{p: p, call: core.CallID(ids.New(ids.PrefixCall)), pr: rn.Principal, input: rn.Input, renewal: &rn, ending: true}
	ctx = core.WithEnding(r.with(ctx))
	if err := r.renew1to5(ctx, rn); err != nil {
		return RenewResult{}, r.refuse(ctx, err)
	}
	resp, err := r.execute(ctx, core.RunRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, Def: r.def,
		Op: r.op, Input: r.input, DH: r.dh})
	return RenewResult{Response: resp, Executed: true, Released: r.released, Gone: r.gone}, err
}

func (r *run) renew1to5(ctx context.Context, rn Renewal) error {
	p := r.p
	r.enter(StepAuthenticate)
	if r.pr.ID == "" || r.pr.Workspace == "" {
		return kelso.New(problem.Unauthenticated, "")
	}
	r.enter(StepResolve)
	opID := rn.Op
	if r.ending {
		renew, _, err := p.cfg.Catalog.Resolve(core.WithRenewal(ctx), r.pr, string(rn.Connection), rn.Op, 0)
		if err != nil {
			return err
		}
		if renew.Keep == nil {
			return kelso.New(problem.NotFound, "renew op")
		}
		opID = renew.Keep.End
	}
	def, op, err := p.cfg.Catalog.Resolve(ctx, r.pr, string(rn.Connection), opID, 0)
	if err != nil {
		return err
	}
	if op == nil || r.ending && def.Ends != rn.Op || !r.ending && (def.Keep == nil || def.Keep.Renew != def.Op.ID) {
		return kelso.New(problem.NotFound, "renew op")
	}
	if err := r.describeOwn(ctx, def, op); err != nil {
		return err
	}
	r.enter(StepOutbound)
	if err := p.checkOutbound(ctx, r.desc, r.input); err != nil {
		return err
	}
	r.decideOwn(KeeperRule)
	return r.checkLocks(ctx, r.desc)
}

// describeOwn is step 3 of a call the gateway makes by itself.
func (r *run) describeOwn(ctx context.Context, def core.OpDef, op kit.AnyOp) (err error) {
	r.def, r.op = def, op
	if r.input, err = CanonicalInput(op, r.input); err != nil {
		return err
	}
	r.enter(StepDescribe)
	desc, summary, err := r.p.cfg.Runtime.Describe(ctx, r.pr, def, op, r.input)
	if err != nil {
		return err
	}
	desc.Now = r.p.cfg.Clock.Now()
	r.desc, r.summary = desc, SafeSummary(summary, targetIDs(desc.Targets)...)
	dh, err := dhOf(r.pr.Workspace, def, r.input)
	if err != nil {
		return hashRefusal("body", err)
	}
	r.dh = [32]byte(dh)
	return nil
}

// decideOwn allows a call the gateway makes by itself, by a rule of its own instead of the policy.
func (r *run) decideOwn(rule string) {
	r.enter(StepDecide)
	r.decision = core.Decision{Outcome: core.OutcomeAllow, Rules: []string{rule}}
	r.decided = true
}

// recordKeeps runs in the transaction of a successful call's audit entry: the item an unkeep op's input names is
// dropped; the item a keep op's output names is recorded, unless the output says that it was released (keep.released);
// and then the record it stands for is dropped, the call's tentative item or the item a renewal renewed. In that order:
// once a workspace is being deleted, the database takes a new item only for one that is there.
func (r *run) recordKeeps(ctx context.Context, q *store.Queries, output json.RawMessage) error {
	k, ks := r.def.Keep, r.p.cfg.Keeps
	if r.ending && ks != nil {
		var out struct {
			Released string `json:"released"`
			Gone     bool   `json:"gone"`
		}
		_ = json.Unmarshal(output, &out) // an end op's answer: only these fields matter here
		r.gone = out.Gone
		if r.released = out.Released; r.released != "" {
			return nil // it stays at the service, so the keeper drops its record once somebody has been told
		}
		return ks.Unkeep(ctx, q, r.pr.Workspace, r.def.Connection.ID, r.renewal.Op, r.renewal.Item, nil)
	}
	if r.renewal == nil { // a renew op names the item it renews, which goes last
		if err := r.dropKept(ctx, q); err != nil {
			return err
		}
	}
	if k == nil || ks == nil {
		return nil
	}
	was := TentativeItem(r.call)
	if r.renewal != nil {
		was = r.renewal.Item
	}
	drop := func() error { return ks.Unkeep(ctx, q, r.pr.Workspace, r.def.Connection.ID, k.Renew, was, nil) }
	var out map[string]any
	if err := json.Unmarshal(output, &out); err != nil {
		return kelso.Wrap(problem.Internal, err, "keep: the output is no object")
	}
	if why, _ := out[k.Released].(string); k.Released != "" && why != "" {
		r.released = why // the renewal released the item: nothing is kept
		return drop()
	}
	item, _ := out[k.ID].(string)
	atS, _ := out[k.At].(string)
	at, err := time.Parse(time.RFC3339, atS)
	if item == "" || err != nil {
		return kelso.New(problem.Internal, "keep: the output names no item or renewal time")
	}
	in := map[string]any{}
	for _, f := range k.Input {
		if v, ok := out[f]; ok && v != "" && v != nil {
			in[f] = v
		}
	}
	input, err := json.Marshal(in)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "keep")
	}
	if r.renewal != nil {
		if err := ks.Renewed(ctx, q, r.pr.Workspace, r.def.Connection.ID, k.Renew, was, r.call); err != nil {
			return err
		}
	}
	chain, family, consumer := r.keptBy()
	if err := ks.Keep(ctx, q, store.KeptPutParams{WorkspaceID: string(r.pr.Workspace),
		ConnectionID: string(r.def.Connection.ID), Op: k.Renew, Item: item, Input: input, RenewAt: at.UTC(), ActsAt: actsAt(k, input),
		CallID: string(r.call), Chain: chain, FamilyID: family, Consumer: consumer, Now: r.p.cfg.Clock.Now()}); err != nil || item == was {
		return err
	}
	return drop()
}

// actsAt is when the service acts on an item by itself, from its recorded input (keep.acts); nil when it doesn't say.
func actsAt(k *manifest.Keep, input json.RawMessage) *time.Time {
	var in map[string]any
	if json.Unmarshal(input, &in) != nil {
		return nil
	}
	v, _ := in[k.Acts].(string)
	at, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil
	}
	at = at.UTC()
	return &at
}

// retract drops the call's tentative item, in a transaction of its own: the service refused the request, so the item
// was never made (kit.Retract). A renewal's pended fields stay: the next renewal finds no copy there and makes one.
func (r *run) retract(ctx context.Context) error {
	k, ks := r.def.Keep, r.p.cfg.Keeps
	if k == nil || ks == nil || r.renewal != nil {
		return nil
	}
	return ks.Retract(ctx, r.pr.Workspace, r.def.Connection.ID, k.Renew, TentativeItem(r.call))
}

// keptBy is the chain, token family and consumer an item this call keeps is recorded under: the caller's, or for a renewal
// the creating requester's, kept across renewals.
func (r *run) keptBy() ([]string, *string, string) {
	if rn := r.renewal; rn != nil {
		return rn.Chain, rn.Family, rn.Consumer
	}
	chain, family := chainIDs(r.pr.Chain), (*string)(nil)
	if r.pr.Family != "" {
		f := string(r.pr.Family)
		family = &f
	}
	return chain, family, r.pr.Consumer()
}

// tentative commits op code's tentative record (kit.Tentative; core.RunRequest.Tentative), in a transaction of its
// own, before the op asks the service: a renewal pends the fields on the item it renews; another keep op's call
// records a tentative item with the fields as its renew op's input. An op that keeps nothing has nothing to record.
func (r *run) tentative(ctx context.Context, fields json.RawMessage) error {
	k, ks := r.def.Keep, r.p.cfg.Keeps
	if k == nil {
		return kelso.New(problem.Internal, "kit.Tentative in an op that keeps nothing")
	}
	var f map[string]any
	if err := json.Unmarshal(fields, &f); err != nil || f == nil {
		return kelso.New(problem.Internal, "kit.Tentative: the fields are no object")
	}
	if ks == nil {
		return nil
	}
	if rn := r.renewal; rn != nil {
		return ks.Pend(ctx, r.pr.Workspace, r.def.Connection.ID, k.Renew, rn.Item, rn.Input, fields)
	}
	now := r.p.cfg.Clock.Now()
	chain, family, consumer := r.keptBy()
	return ks.Tentative(ctx, r.pr.Workspace, store.KeptPutParams{WorkspaceID: string(r.pr.Workspace),
		ConnectionID: string(r.def.Connection.ID), Op: k.Renew, Item: TentativeItem(r.call), Input: fields, ActsAt: actsAt(k, fields),
		RenewAt: now.Add(TentativeWait).UTC(), CallID: string(r.call), Chain: chain, FamilyID: family, Consumer: consumer, Now: now})
}

// dropKept drops the item an unkeep op's input names.
func (r *run) dropKept(ctx context.Context, q *store.Queries) error {
	if r.def.Unkeep == "" || r.p.cfg.Keeps == nil {
		return nil
	}
	var in map[string]any
	if err := json.Unmarshal(r.input, &in); err != nil {
		return nil // the op ran on this input: it decodes
	}
	item, _ := in[r.def.UnkeepField].(string)
	if item == "" {
		return nil
	}
	// The item is the one the call names only where its recorded input agrees (the same conversation): a call that
	// names the id elsewhere found nothing of it, and must not end it.
	want := map[string]any{}
	for _, f := range r.def.UnkeepMatch {
		v, ok := in[f]
		if !ok || v == nil || v == "" {
			return nil
		}
		want[f] = v
	}
	match, err := json.Marshal(want)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "unkeep")
	}
	drop := r.p.cfg.Keeps.Taken
	if r.renewal != nil { // it is the one at work on the item, and looked for a copy as well
		drop = r.p.cfg.Keeps.Unkeep
	}
	return drop(ctx, q, r.pr.Workspace, r.def.Connection.ID, r.def.Unkeep, item, match)
}

// dropGone drops the item an unkeep op's input names when its execution found the item gone (Gone).
func (r *run) dropGone(ctx context.Context, q *store.Queries, ke *kelso.Error) error {
	if !Gone(ke) {
		return nil
	}
	return r.dropKept(ctx, q)
}

// Gone reports whether a failed execution found its item gone in the service: not_found from the connector (its
// own error or the service's), never a not_found the gateway made, such as a declared read the token's op
// constraints don't allow ("op"): that is no news about the item, and dropping it would stop its renewal.
func Gone(err error) bool {
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.NotFound || ke.Err == nil {
		return false
	}
	var ce *kit.CallError
	var se *kit.Error
	return errors.As(ke.Err, &ce) || errors.As(ke.Err, &se)
}

func chainIDs(c core.Chain) []string {
	out := make([]string, len(c.IDs))
	for i, id := range c.IDs {
		out[i] = string(id)
	}
	return out
}
