package core

import (
	"context"

	"viakelso.com/kelso/gateway/internal/store"
)

// Workspace limit settings (23 Watches, Limits; The queue, Limits across subscriptions). The counts of watches and
// subscriptions a principal (chain root and client, OwnerKey) or the whole workspace may hold are workspace settings
// an admin changes, each with a plain default; they are not caps fixed in code. A refusal at one is limit_exceeded
// naming the limit (detail) and the setting (kelso.Error.Setting), the admin's settings page highlights a principal
// at NearLimit or past it, and the gateway audits the crossing (watch.limit_near, watch.limit_reached and the same of
// subscriptions).
//
// What the counts protect. Watches share sources (one per connection, kind, arguments and chain root), and the
// broker's polling is bounded by sources, not watches: sources per connection and the poll budget of each rate group
// ([Admission]). A watch costs a row, a re-evaluation on each policy change, and screening fan-out, which watches per
// source (32) bounds. A subscription costs a row, a data key and its queue, whose bytes the queue's storage limit
// bounds. So the defaults are sized for the work, not for a scarce session: 500 watches fit an app with about ten
// connections watching mail, chat and issues on each many times over; the workspace's 5 000 leave room for ten such
// clients. Subscriptions default to 20 and 500.
//
// The approval limits (08 rule 4) are settings of the same kind. pending_approvals_per_principal caps the open
// requests one principal (a requester leaf: an agent above all) may put in front of the approvers at once; a
// request past it is too_many_pending naming the setting. Its default of 20 is for the approvers' attention, not a
// service's capacity: a looping or hostile agent can't flood their queues and wear them into approving by habit
// (08 Approval fatigue). joiners_per_approval caps the chains from other leaves recorded as joining one identical
// pending approval (they view and wait on it); a further one gets its own approval, so it bounds the record, not
// what is allowed. Raising either is a widening (LimitWidens): under the two-person rule it is held for a second
// owner or admin.
const (
	SettingWatchesPerPrincipal       = "watches_per_principal"
	SettingWatchesPerWorkspace       = "watches_per_workspace"
	SettingSubscriptionsPerPrincipal = "subscriptions_per_principal"
	SettingSubscriptionsPerWorkspace = "subscriptions_per_workspace"
	SettingPendingApprovals          = "pending_approvals_per_principal"
	SettingJoinersPerApproval        = "joiners_per_approval"
)

// LimitSettingNames lists the limit settings in the order the API shows them.
var LimitSettingNames = []string{SettingWatchesPerPrincipal, SettingWatchesPerWorkspace, SettingSubscriptionsPerPrincipal,
	SettingSubscriptionsPerWorkspace, SettingPendingApprovals, SettingJoinersPerApproval}

// LimitWidens reports whether raising a limit setting is a widening, held under the two-person rule: the approval
// limits, which guard the approvers rather than the gateway's work.
func LimitWidens(setting string) bool {
	return setting == SettingPendingApprovals || setting == SettingJoinersPerApproval
}

// Default values of the limit settings.
const (
	DefaultWatchesPerPrincipal       = 500
	DefaultWatchesPerWorkspace       = 5000
	DefaultSubscriptionsPerPrincipal = 20
	DefaultSubscriptionsPerWorkspace = 500
	DefaultPendingApprovals          = 20
	DefaultJoinersPerApproval        = 16
	// MaxLimitSetting is the largest value a limit setting takes (a typo guard, not a cap of its own).
	MaxLimitSetting = 1_000_000
)

// LimitSettings is a workspace's limit settings in force. A zero field means the default.
type LimitSettings struct {
	WatchesPerPrincipal, WatchesPerWorkspace             int
	SubscriptionsPerPrincipal, SubscriptionsPerWorkspace int
	PendingApprovals, JoinersPerApproval                 int
}

// LimitSettingDefaults is every limit setting at its default.
var LimitSettingDefaults = LimitSettings{
	WatchesPerPrincipal: DefaultWatchesPerPrincipal, WatchesPerWorkspace: DefaultWatchesPerWorkspace,
	SubscriptionsPerPrincipal: DefaultSubscriptionsPerPrincipal, SubscriptionsPerWorkspace: DefaultSubscriptionsPerWorkspace,
	PendingApprovals: DefaultPendingApprovals, JoinersPerApproval: DefaultJoinersPerApproval,
}

// Or fills s's zero fields from d.
func (s LimitSettings) Or(d LimitSettings) LimitSettings {
	or := func(v *int, def int) {
		if *v <= 0 {
			*v = def
		}
	}
	or(&s.WatchesPerPrincipal, d.WatchesPerPrincipal)
	or(&s.WatchesPerWorkspace, d.WatchesPerWorkspace)
	or(&s.SubscriptionsPerPrincipal, d.SubscriptionsPerPrincipal)
	or(&s.SubscriptionsPerWorkspace, d.SubscriptionsPerWorkspace)
	or(&s.PendingApprovals, d.PendingApprovals)
	or(&s.JoinersPerApproval, d.JoinersPerApproval)
	return s
}

// Field is the field of s that holds setting, nil for a name that isn't a limit setting.
func (s *LimitSettings) Field(setting string) *int {
	switch setting {
	case SettingWatchesPerPrincipal:
		return &s.WatchesPerPrincipal
	case SettingWatchesPerWorkspace:
		return &s.WatchesPerWorkspace
	case SettingSubscriptionsPerPrincipal:
		return &s.SubscriptionsPerPrincipal
	case SettingSubscriptionsPerWorkspace:
		return &s.SubscriptionsPerWorkspace
	case SettingPendingApprovals:
		return &s.PendingApprovals
	case SettingJoinersPerApproval:
		return &s.JoinersPerApproval
	}
	return nil
}

// ReadLimitSettings reads the workspace's limit settings in q's transaction: the fields an admin set, zero for the
// others (LimitSettings.Or fills them).
func ReadLimitSettings(ctx context.Context, q *store.Queries, wsp WorkspaceID) (LimitSettings, error) {
	rows, err := q.WorkspaceLimits(ctx, string(wsp))
	if err != nil || len(rows) == 0 {
		return LimitSettings{}, err
	}
	return LimitSettingsOf(rows[0]), nil
}

// LimitSettingsOf is the limit settings of a workspace row: the fields an admin set, zero for the others.
func LimitSettingsOf(r store.WorkspaceLimitsRow) LimitSettings {
	v := func(p *int32) int {
		if p == nil {
			return 0
		}
		return int(*p)
	}
	return LimitSettings{WatchesPerPrincipal: v(r.WatchesPerPrincipal), WatchesPerWorkspace: v(r.WatchesPerWorkspace),
		SubscriptionsPerPrincipal: v(r.SubscriptionsPerPrincipal), SubscriptionsPerWorkspace: v(r.SubscriptionsPerWorkspace),
		PendingApprovals: v(r.PendingApprovalsPerPrincipal), JoinersPerApproval: v(r.JoinersPerApproval)}
}

// NearLimit is the count at which a principal or the workspace is near a limit of n: four fifths of it, at least 1.
func NearLimit(n int) int { return max(1, n-n/5) }
