package store

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// Accounts that belong to no workspace and that nobody can sign in to (29 Accounts nobody can reach).

// CountUnreachable notes which accounts are unreachable now and adds the time since the last look to what each has waited,
// unless that is more than maxGap. It returns how many are new.
func (i *Identity) CountUnreachable(ctx context.Context, maxGap time.Duration) (found int64, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		if _, err := q.ForgetReachable(ctx); err != nil {
			return err
		}
		if err := q.CountUnreachable(ctx, maxGap.Seconds()); err != nil {
			return err
		}
		found, err = q.FindUnreachable(ctx)
		return err
	})
	return found, err
}

// DueUnreachable returns at most limit accounts that have waited for as long as wait and whose next try has come.
func (i *Identity) DueUnreachable(ctx context.Context, wait time.Duration, limit int32) (out []string, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		out, err = q.DueUnreachable(ctx, wait.Seconds(), limit)
		return err
	})
	return out, err
}

// PostponeUnreachable puts the account's next try off before this one: by first, by twice that the next time, and so on up to most.
// It returns the pause and since when the account is due, and false when it isn't any more or another gateway has taken it up.
func (i *Identity) PostponeUnreachable(ctx context.Context, account string, wait, first, most time.Duration) (since time.Time, pause time.Duration, mine bool, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		rows, err := q.PostponeUnreachable(ctx, first.Seconds(), most.Seconds(), account, wait.Seconds())
		if mine = err == nil && len(rows) == 1; mine {
			since, pause = rows[0].DueSince, time.Duration(rows[0].PauseSecs*float64(time.Second))
		}
		return err
	})
	return since, pause, mine && err == nil, err
}

// RemoveUnreachable removes the account with everything of it on the identity side and writes e, if it is still unreachable and
// has waited for as long as wait. The caller has settled it with every workspace (SettleUnreachable).
func (i *Identity) RemoveUnreachable(ctx context.Context, account string, wait time.Duration, e HomeEntry) (removed bool, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		// Every row that could keep the account refers to it, so with this lock none can be added.
		if _, err := q.LockAccount(ctx, account); err != nil {
			if IsNotFound(err) {
				return nil // another gateway did it
			}
			return err
		}
		still, err := q.StillUnreachable(ctx, account, wait.Seconds())
		if err != nil || !still {
			return err
		}
		for _, del := range []func(context.Context, string) error{q.DeleteAccountGrants, q.DeleteAccountSessions, q.DeleteAccountCeremonies,
			q.DeleteAccountPasskeys, q.DeleteAccountEmails, q.DeleteAccountMemberships, q.ForgetUnreachable} {
			if err := del(ctx, account); err != nil {
				return err
			}
		}
		if _, err := q.DeleteAccount(ctx, account); err != nil {
			return err
		}
		removed = true
		return e.enqueue(ctx, q)
	})
	return removed && err == nil, err
}

// Unreachable is an account that waits for its removal, as far as the identity side knows.
type Unreachable struct {
	Account    string        `json:"account"`
	Since      time.Time     `json:"since"`
	Waited     time.Duration `json:"-"`
	LastSignIn *time.Time    `json:"last_sign_in,omitempty"`
}

// ListUnreachable returns at most limit accounts that wait for their removal, the next to go first, and how many there are.
func (i *Identity) ListUnreachable(ctx context.Context, limit int32) (out []Unreachable, total int64, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		if total, err = q.CountAllUnreachable(ctx); err != nil {
			return err
		}
		rows, err := q.ListUnreachable(ctx, limit)
		for _, r := range rows {
			out = append(out, Unreachable{Account: r.AccountID, Since: r.Since, LastSignIn: r.LastSignIn,
				Waited: time.Duration(r.WaitedSecs * float64(time.Second))})
		}
		return err
	})
	return out, total, err
}

// SettleUnreachable starts the time of those of accounts again that were members of the workspace after it had begun: at the end
// of the membership, or from zero if that isn't over, or nobody knows when it ended. The workspace's own side decides who is a
// member, and the identity side's index can lack one.
func (i *Identity) SettleUnreachable(ctx context.Context, st *Store, wsp ids.WorkspaceID, accounts []string) error {
	var ends []TeamMembershipEndsRow
	if err := st.WithWorkspace(ctx, wsp, func(q *Queries) (err error) {
		ends, err = q.TeamMembershipEnds(ctx, string(wsp), accounts)
		return err
	}); err != nil || len(ends) == 0 {
		return err
	}
	return i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		for _, e := range ends {
			var err error
			if e.Still {
				err = q.ForgetUnreachable(ctx, e.AccountID) // the next look finds it again
			} else {
				err = q.RestartUnreachable(ctx, e.AccountID, e.EndedAt)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// SettleAllUnreachable does so for every account that waits. A workspace that is being deleted needs it while its members are
// still known: afterwards nobody can say when they left.
func (i *Identity) SettleAllUnreachable(ctx context.Context, st *Store, wsp ids.WorkspaceID) error {
	const page = 1000
	for after := ""; ; {
		var accounts []string
		if err := i.WithIdentity(ctx, func(q *identitydb.Queries) (err error) {
			accounts, err = q.UnreachablePage(ctx, after, page)
			return err
		}); err != nil || len(accounts) == 0 {
			return err
		}
		if err := i.SettleUnreachable(ctx, st, wsp, accounts); err != nil {
			return err
		}
		after = accounts[len(accounts)-1]
	}
}
