package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// Management modes and locks (27 Broker management modes and locks, ADR-0039): how much of this broker the gateway
// may manage. Only these local commands change them; a running broker reports a change at once and enforces it on
// every tunnel change.

// modeAllows says what a mode lets the gateway do, for `manage show` and `manage set`.
var modeAllows = map[string]string{
	brokerlocal.ModeRemote: "the gateway creates connections within the creation cap (a self-hosted host with an owner " +
		"confirmation) and puts credentials; it can only narrow ceilings",
	brokerlocal.ModeConfirmed: "every connection the gateway creates needs an owner's passkey confirmation, which this " +
		"broker verifies; the gateway puts credentials, and can only narrow what a connection may do",
	brokerlocal.ModeLocal: "the gateway may only narrow, disable and re-authorise an account a connection already pins; " +
		"connections and first credentials are added on this host (kelso-broker connection add, credential set)",
}

// lockNote is what a lock does, for people.
const lockNote = "a lock is a maximum ceiling no change from the gateway exceeds; a full lock also keeps the " +
	"credential as set on this host: the gateway may then only narrow or disable the connection. " +
	"kelso-broker lock clear <connection> lifts it"

type lockJSON struct {
	ID        string      `json:"id"`
	Connector string      `json:"connector,omitempty"`
	Status    string      `json:"status,omitempty"`
	Full      bool        `json:"full"`
	Max       ceilingJSON `json:"max"`
}

type manageJSON struct {
	Mode         string            `json:"mode"`
	Allows       string            `json:"allows"`
	Locks        []lockJSON        `json:"locks"`
	Lock         string            `json:"lock"`
	AccountLocks []accountLockJSON `json:"account_locks,omitempty"` // in a broker pool
}

// accountLockJSON is what all locks on one account say together. It outlives the connections they were set on.
type accountLockJSON struct {
	ID          string       `json:"id"`
	Connections []string     `json:"connections"`
	Gone        []string     `json:"gone,omitempty"`    // deleted, or moved to another account
	Unknown     []string     `json:"unknown,omitempty"` // Error says why
	Full        *bool        `json:"full,omitempty"`
	Max         *ceilingJSON `json:"max,omitempty"`
	Clear       string       `json:"clear,omitempty"` // the command that ends it
	Repair      string       `json:"repair,omitempty"`
	Error       string       `json:"error,omitempty"`
}

func accountLockOut(l state.AccountLock) accountLockJSON {
	out := accountLockJSON{ID: l.ID, Connections: append([]string{}, l.Connections...), Gone: l.Gone, Unknown: l.Unknown}
	if l.Lock.Max.Access != "" {
		max := ceilingOut(l.Lock.Max)
		out.Full, out.Max, out.Clear = &l.Lock.Full, &max, clearAccount(l.ID)
	}
	if l.Err != nil {
		out.Error = "can't be read, so the account stays limited: " + l.Err.Error()
		if damaged, all := state.LimitDamaged(l.Err); all {
			out.Repair = "put the store's own limits file back, or give up what only the old limits know: kelso-broker limit reset --all"
		} else if damaged {
			out.Repair = "kelso-broker limit reset " + l.ID + " makes a new limit from the account's connections"
		}
	}
	return out
}

// clearAccount is the command that ends the locks of the account with this id, or of a connection's.
func clearAccount(id string) string { return "kelso-broker lock clear " + id + " --account" }

// unreadable turns an unreadable management object into the operator's next step.
func unreadable(err error) error {
	if errors.Is(err, state.ErrManagementUnreadable) {
		return errors.New("the stored management object doesn't decode (damaged, or written by a newer broker); " +
			"the gateway is held to local mode with every connection fully locked until you run " +
			"kelso-broker manage reset --mode <remote|confirmed|local>, which also clears the lock of every connection (in a broker pool those of accounts stay)")
	}
	return err
}

func manageShow(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	m, err := a.state.Management()
	if err != nil {
		return nil, unreadable(err)
	}
	out := manageJSON{Mode: m.Mode, Allows: modeAllows[m.Mode], Locks: []lockJSON{}, Lock: lockNote}
	for _, id := range m.LockedIDs() {
		l := m.Locks[id]
		j := lockJSON{ID: id, Full: l.Full, Max: ceilingOut(l.Max)}
		if rec, ok, err := a.state.Record(id); err == nil && ok {
			j.Connector, j.Status = rec.Connector, rec.Status
		}
		out.Locks = append(out.Locks, j)
	}
	accounts, err := a.state.AccountLocks()
	if err != nil {
		return nil, err
	}
	for _, l := range accounts {
		out.AccountLocks = append(out.AccountLocks, accountLockOut(l))
	}
	return out, nil
}

type modeArgs struct {
	Mode string `json:"mode"`
}

func manageSet(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in modeArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if !brokerlocal.ValidMode(in.Mode) {
		return nil, fmt.Errorf("mode %q: remote, confirmed or local", in.Mode)
	}
	changed, err := a.state.SetMode(in.Mode)
	if err != nil {
		return nil, unreadable(err)
	}
	a.notify()
	if !changed {
		return fmt.Sprintf("the management mode is already %s: %s", in.Mode, modeAllows[in.Mode]), nil
	}
	return fmt.Sprintf("management mode %s: %s", in.Mode, modeAllows[in.Mode]), nil
}

func manageReset(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in modeArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := a.state.ResetManagement(in.Mode); err != nil {
		return nil, err
	}
	a.notify()
	locks := "no locks"
	if l, err := a.state.AccountLocks(); err != nil || len(l) > 0 {
		locks = "no locks on connections; those on accounts stay (kelso-broker manage show)"
	}
	return fmt.Sprintf("management reset: mode %s, %s: %s", in.Mode, locks, modeAllows[in.Mode]), nil
}

type lockArgs struct {
	Connection string `json:"connection"`
	Access     string `json:"access,omitempty"`
	Raw        string `json:"raw,omitempty"`
	MCP        string `json:"mcp,omitempty"`
	Full       bool   `json:"full,omitempty"`
}

func lockSet(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in lockArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.Connection == "" {
		return nil, errors.New("a connection id is required")
	}
	l, changed, err := a.state.SetLock(in.Connection, state.LockOptions{Access: in.Access, Raw: in.Raw, MCP: in.MCP, Full: in.Full})
	if err != nil {
		return nil, unreadable(err)
	}
	a.notify()
	what := fmt.Sprintf("at most access %s, raw %s, mcp %s", l.Max.Access, l.Max.Raw, l.Max.MCP)
	if l.Full {
		what += ", the credential as set here (full)"
	}
	if !changed {
		return fmt.Sprintf("connection %s was locked so already: %s", in.Connection, what), nil
	}
	return fmt.Sprintf("connection %s is locked: %s. %s", in.Connection, what, lockNote), nil
}

type lockClearArgs struct {
	Connection string `json:"connection"`
	Account    bool   `json:"account,omitempty"`
}

func lockClear(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in lockClearArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.Connection == "" {
		return nil, errors.New("a connection id is required")
	}
	if !in.Account && state.IsAccountID(in.Connection) {
		return nil, fmt.Errorf("%s is an account, not a connection: %s ends all its locks", in.Connection, clearAccount(in.Connection))
	}
	if in.Account {
		changed, err := a.state.ClearAccountLock(in.Connection)
		if err != nil {
			return nil, unreadable(err)
		}
		a.notify()
		if state.IsAccountID(in.Connection) {
			return fmt.Sprintf("account %s is unlocked, with all its connections", in.Connection), nil
		}
		rec, exists, err := a.state.Record(in.Connection)
		switch {
		case err != nil:
			return nil, fmt.Errorf("the lock of the account is cleared: %t, but connection %s can't be read: %w", changed, in.Connection, err)
		case !exists || rec.Account == "": // it stands for the account it locked
			if !changed {
				return fmt.Sprintf("connection %s has no account, and none that it locked is locked", in.Connection) + leftLocked(a, in.Connection), nil
			}
			out := fmt.Sprintf("the account that connection %s locked before is unlocked, with all its connections", in.Connection)
			if m, err := a.state.Management(); err != nil {
				return nil, unreadable(err)
			} else if _, own := m.Lock(in.Connection); own {
				out += fmt.Sprintf(". The connection itself stays locked: kelso-broker lock clear %s", in.Connection)
			}
			return out + leftLocked(a, in.Connection), nil
		case !changed:
			return fmt.Sprintf("the account of connection %s was not locked", in.Connection) + leftLocked(a, in.Connection), nil
		}
		return fmt.Sprintf("the account of connection %s is unlocked, with all its connections", in.Connection) + leftLocked(a, in.Connection), nil
	}
	changed, err := a.state.ClearLock(in.Connection)
	if err != nil {
		return nil, unreadable(err)
	}
	a.notify()
	left, locked, err := a.state.AccountLockOf(in.Connection)
	if err != nil {
		return nil, fmt.Errorf("connection %s has no lock now, but whether its account has one can't be read: %w", in.Connection, err)
	}
	if locked {
		was := "is unlocked"
		if !changed {
			was = "was not locked"
		}
		return fmt.Sprintf("connection %s %s, but its account stays locked, by %s. %s ends all locks "+
			"of the account", in.Connection, was, lockedBy(left), clearAccount(in.Connection)) + leftLocked(a, in.Connection), nil
	}
	if !changed {
		return fmt.Sprintf("connection %s was not locked", in.Connection) + leftLocked(a, in.Connection), nil
	}
	return fmt.Sprintf("connection %s is unlocked: the broker's management mode applies to it again", in.Connection) + leftLocked(a, in.Connection), nil
}

// leftLocked says which accounts a connection locked and then left: their locks stay, and its id doesn't end them.
func leftLocked(a *app, con string) string {
	ids, unread, err := a.state.LocksLeftBy(con)
	if err != nil {
		return ". Whether it left a lock on another account can't be read: " + err.Error()
	}
	var b strings.Builder
	for _, id := range ids {
		fmt.Fprintf(&b, ". Account %s, which it locked before, stays locked: %s ends all locks of that account", id, clearAccount(id))
	}
	if unread > 0 {
		fmt.Fprintf(&b, ". The limits of %s can't be read, so they don't tell whether it locked them: kelso-broker manage show", accounts(unread))
	}
	return b.String()
}

func accounts(n int) string {
	if n == 1 {
		return "1 account"
	}
	return fmt.Sprintf("%d accounts", n)
}

type limitResetArgs struct {
	Account string `json:"account,omitempty"`
	All     bool   `json:"all,omitempty"`
}

func limitReset(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in limitResetArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.All == (in.Account != "") {
		return nil, errors.New("limit reset takes the id of an account from kelso-broker manage show, or --all")
	}
	var r state.LimitReset
	var err error
	if in.All {
		r, err = a.state.ResetAllLimits()
	} else {
		r, err = a.state.ResetAccountLimit(in.Account)
	}
	if err != nil {
		return nil, unreadable(err)
	}
	a.notify()
	out := "account " + in.Account + " has a new limit"
	if in.All {
		out = fmt.Sprintf("the store now belongs to this limits file, with new limits for %s", accounts(r.Accounts))
	}
	if len(r.Connections) > 0 {
		out += ": what " + strings.Join(r.Connections, ", ") + " and their own locks allow"
	} else if !in.All {
		out = "account " + in.Account + " has no connection, so it has no limit and no lock until somebody signs in to it or it is given to one"
	}
	out += ". What only the old limit knew is lost: narrower ceilings, and locks of connections that were deleted or got another account, or from before a manage reset"
	if len(r.Lost) > 0 {
		out += " (" + strings.Join(r.Lost, ", ") + ")"
	}
	return out + ". Lock an account again by kelso-broker lock set <connection>", nil
}

// lockedBy names the connections whose locks an account still has.
func lockedBy(l state.AccountLock) string {
	by := slices.Clone(l.Connections)
	for _, id := range l.Gone {
		by = append(by, id+" (deleted or moved)")
	}
	return strings.Join(by, ", ")
}
