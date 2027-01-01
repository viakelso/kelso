package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Raising an approval limit (core.LimitWidens: pending_approvals_per_principal, joiners_per_approval) is a widening
// (08 rule 4): more open requests in front of the approvers at once, more chains waiting on one approval. While the
// two-person rule holds, such a change is held as kelso.settings.limits@1 for a second owner or admin, with the
// request's other limits; it runs, once approved, only while the limits it was asked against are still in place
// and its requester is still an active owner or admin. Lowering one, or raising it while the rule holds nothing,
// goes ahead at once, like every other limit.

// limitsBase is the key of the held change's fingerprint of the limits it replaces.
const limitsBase = "base"

// OpNames lists the internal ops the workspace settings run, for approvals.Config.InternalOps; they are held under
// the two-person rule, so the requester's own user never decides them (approvals.Config.RuleOps).
func OpNames() []string { return []string{core.OpSettingsLimits} }

// Ops returns the internal ops the workspace settings run, for pipeline.Config.InternalOps.
func (a *Admin) Ops() core.InternalOps { return core.InternalOps{core.OpSettingsLimits: limitsOp{a}} }

// limitsFingerprint identifies the stored limit settings a held change replaces.
func limitsFingerprint(set core.LimitSettings) string {
	vals := make([]int, 0, len(core.LimitSettingNames))
	for _, n := range core.LimitSettingNames {
		vals = append(vals, *set.Field(n))
	}
	b, _ := json.Marshal(vals)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

// inForce gives the value of c's setting in force before (under set) and after the change: 0 is the default.
func inForce(set core.LimitSettings, c limitChange) (was, to int) {
	from := set.Or(core.LimitSettingDefaults)
	if to = c.to; to <= 0 {
		to = *core.LimitSettingDefaults.Field(c.setting)
	}
	return *from.Field(c.setting), to
}

// widens reports whether changes against the stored settings set raise an approval limit in force.
func widens(set core.LimitSettings, changes []limitChange) bool {
	return slices.ContainsFunc(changes, func(c limitChange) bool {
		was, to := inForce(set, c)
		return core.LimitWidens(c.setting) && to > was
	})
}

// changed says every limit in force that changes, also one that by itself wouldn't wait: the second person approves them all.
func changed(set core.LimitSettings, changes []limitChange) []string {
	var out []string
	for _, c := range changes {
		switch was, to := inForce(set, c); {
		case to > was:
			out = append(out, fmt.Sprintf("%s rises from %d to %d", c.setting, was, to))
		case to < was:
			out = append(out, fmt.Sprintf("%s falls from %d to %d", c.setting, was, to))
		}
	}
	return out
}

// limitsHold is a limits change the two-person rule holds: the fingerprint of the limits it replaces, and what it
// changes.
type limitsHold struct {
	base string
	why  []string
}

// needsHold decides, in q's transaction against the limits was it replaces (read under lockLimits), whether changes
// are held: they raise an approval limit and the two-person rule holds. other says the request changes a setting
// other than the limits, which a held change doesn't carry.
func (a *Admin) needsHold(ctx context.Context, q *store.Queries, was core.LimitSettings, changes []limitChange, other bool) (*limitsHold, error) {
	if !widens(was, changes) {
		return nil, nil
	}
	if a.cfg.Rule == nil {
		return nil, kelso.New(problem.Internal, "admin: the two-person rule is not wired")
	}
	holds, err := a.cfg.Rule.Holds(ctx, q, a.cfg.Workspace)
	if err != nil || !holds {
		return nil, err
	}
	if other {
		return nil, kelso.New(problem.InvalidInput,
			"raising an approval limit waits for a second owner or admin: change shared_person_accounts on its own")
	}
	return &limitsHold{base: limitsFingerprint(was), why: changed(was, changes)}, nil
}

// holdLimits holds changes for a second owner or admin, once the transaction that decided h has ended, and answers
// core.HeldError with the approval. The approval binds h's base: it runs only while those limits are in place.
func (a *Admin) holdLimits(ctx context.Context, p core.Principal, changes []limitChange, h limitsHold) error {
	bind := map[string]string{limitsBase: h.base}
	for _, c := range changes {
		bind[c.setting] = strconv.Itoa(c.to)
	}
	held, err := a.cfg.Rule.HoldFor(ctx, p, core.OpSettingsLimits, bind, "Raise the workspace's approval limits", h.why)
	if err != nil {
		return err
	}
	return &core.HeldError{Approval: held}
}

// limitsOp runs an approved kelso.settings.limits@1 in the execution's transaction, as its requester.
type limitsOp struct{ a *Admin }

func (o limitsOp) Execute(ctx context.Context, q *store.Queries, ap core.Approval) ([]byte, error) {
	a := o.a
	mismatch := kelso.New(problem.Conflict, "the limits change does not match its approval")
	if q == nil || ap.Workspace != a.cfg.Workspace || ap.Connection != "" || ap.Bind[limitsBase] == "" {
		return nil, mismatch
	}
	var changes []limitChange
	for k, v := range ap.Bind {
		if k == limitsBase {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > core.MaxLimitSetting || !slices.Contains(core.LimitSettingNames, k) {
			return nil, mismatch
		}
		changes = append(changes, limitChange{k, n})
	}
	slices.SortFunc(changes, func(x, y limitChange) int {
		return slices.Index(core.LimitSettingNames, x.setting) - slices.Index(core.LimitSettingNames, y.setting)
	})
	by := ap.Requester.Root()
	us, err := q.ApprovalUserState(ctx, string(a.cfg.Workspace), string(by))
	if err != nil {
		return nil, internal(err)
	}
	if len(us) == 0 || us[0].Status != "active" ||
		!slices.Contains(us[0].Roles, store.RoleOwner) && !slices.Contains(us[0].Roles, store.RoleAdmin) {
		return nil, kelso.New(problem.LevelRequired, "the requester is no longer an owner or admin; an admin asks again")
	}
	was, err := a.lockLimits(ctx, q)
	if err != nil {
		return nil, err
	}
	if limitsFingerprint(was) != ap.Bind[limitsBase] {
		return nil, kelso.New(problem.Conflict, "the workspace's limits changed since this was asked; ask again")
	}
	if err := a.writeLimits(ctx, q, by, was, changes, ap.ID); err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, c := range changes {
		out[c.setting] = c.to
	}
	return json.Marshal(out)
}
