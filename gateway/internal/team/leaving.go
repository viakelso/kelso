package team

import (
	"context"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// Leaving is what the removal of a member would stop, and what goes on with their account (14 Members leaving).
type Leaving struct {
	// Theirs are the shared connections in use whose account may be the member's: it is the account of one of their personal
	// connections, or they set its credential last, which doesn't say whose account it is. Unknown are those of which nobody knows
	// who set it. A bot's account is in neither, where the connector tells a bot.
	Theirs, Unknown []LeavingConnection
	Agents          []LeavingAgent
	AskedAbout      []LeavingAgent // agents of the workspace that name the member as the person to ask. They go on
	Apps            []LeavingApp
	Personal        []LeavingConnection
	// Watches counts all of them, and WatchesActive those that aren't paused. Drafts are those kelso keeps with the personal
	// connections, Requests those that wait for a decision, and Invites the open ones they made.
	Watches, WatchesActive, Drafts, Requests, Invites int
}

// Why a shared connection is among Theirs.
const (
	ReasonSameAccount = "same_account" // the account of one of their personal connections
	ReasonSignedIn    = "signed_in"    // they set the credential last; whose account it is, kelso doesn't know
)

// LeavingConnection names a connection; AccountLabel is the service's text, display-escaped. Reason is set in Theirs only.
type LeavingConnection struct{ ID, Label, Connector, AccountLabel, Reason string }

func leavingConnection(c store.Connection) LeavingConnection {
	out := LeavingConnection{ID: c.ID, Label: c.Label, Connector: c.Connector}
	if c.AccountLabel != nil {
		out.AccountLabel, _ = screen.EscapeLine(*c.AccountLabel)
	}
	return out
}

func (c LeavingConnection) because(reason string) LeavingConnection {
	c.Reason = reason
	return c
}

// LeavingAgent is an agent that can still work.
type LeavingAgent struct {
	ID, Name string
	LastUsed time.Time // zero: never
	Offered  bool      // to the workspace, by the member, and nobody has accepted it yet: their removal ends the offer
}

// LeavingApp is an app that the member let in.
type LeavingApp struct{ ID, Name string }

// Leaving reads what removing or disabling a member stops, for whoever may do that. It changes nothing.
func (s *Service) Leaving(ctx context.Context, p core.Principal, id core.UserID) (Leaving, error) {
	var out Leaving
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		c, err := managerOf(ctx, q, p)
		if err != nil {
			return err
		}
		t, err := getUser(ctx, q, p.Workspace, id)
		if err != nil {
			return err
		}
		if t.Status == core.UserLeft {
			return kelso.New(problem.NotFound, "user")
		}
		if slices.Contains(t.Roles, store.RoleOwner) && !c.owner() {
			return kelso.New(problem.LevelRequired, "only an owner removes an owner")
		}
		wsp, user := string(p.Workspace), string(id)
		personal, err := q.MemberPersonalConnections(ctx, wsp, user)
		if err != nil {
			return err
		}
		for _, cn := range personal {
			if cn.Status != brokerlocal.StatusDisabled {
				out.Personal = append(out.Personal, leavingConnection(cn))
			}
		}
		shared, err := q.MemberSharedAccounts(ctx, wsp)
		if err != nil {
			return err
		}
		for _, r := range shared {
			_, kind := s.account(r.Connection)
			switch {
			case kind == manifest.ActorBot:
			case slices.ContainsFunc(personal, func(o store.Connection) bool { return s.sameAccount(r.Connection, o) }):
				out.Theirs = append(out.Theirs, leavingConnection(r.Connection).because(ReasonSameAccount))
			case r.SetBy == user:
				out.Theirs = append(out.Theirs, leavingConnection(r.Connection).because(ReasonSignedIn))
			case r.SetBy == "":
				out.Unknown = append(out.Unknown, leavingConnection(r.Connection))
			}
		}
		agents, err := q.MemberLivingAgents(ctx, wsp, user)
		if err != nil {
			return err
		}
		offers, err := q.ListAgentOffers(ctx, wsp, &user)
		if err != nil {
			return err
		}
		for _, a := range agents {
			v := LeavingAgent{ID: a.ID, Name: a.Name, Offered: slices.ContainsFunc(offers, func(o store.ListAgentOffersRow) bool { return o.AgentOffer.AgentID == a.ID })}
			if a.LastUsed > 0 {
				v.LastUsed = time.Unix(a.LastUsed, 0).UTC()
			}
			out.Agents = append(out.Agents, v)
		}
		asked, err := q.MemberAskedAbout(ctx, wsp, user)
		if err != nil {
			return err
		}
		for _, a := range asked {
			out.AskedAbout = append(out.AskedAbout, LeavingAgent{ID: a.ID, Name: a.Name})
		}
		apps, err := q.MemberLivingApps(ctx, wsp, user)
		if err != nil {
			return err
		}
		for _, a := range apps {
			out.Apps = append(out.Apps, LeavingApp{ID: a.ID, Name: a.Name})
		}
		n, err := q.MemberLeavingCounts(ctx, wsp, user, s.now())
		out.Watches, out.WatchesActive, out.Drafts = int(n.Watches), int(n.WatchesActive), int(n.Drafts)
		out.Requests, out.Invites = int(n.Requests), int(n.Invites)
		return err
	})
	if err != nil {
		return Leaving{}, internal(err)
	}
	return out, nil
}

// account is the server and the kind of a connection's account.
func (s *Service) account(c store.Connection) (host, kind string) {
	if c.AccountKind != nil {
		kind = *c.AccountKind
	}
	if s.cfg.Account != nil {
		return s.cfg.Account(c)
	}
	return "", kind
}

// sameAccount compares as the API says it of account_id: the connector, the server and the id.
func (s *Service) sameAccount(a, b store.Connection) bool {
	if a.Connector != b.Connector || a.AccountID == nil || b.AccountID == nil || *a.AccountID != *b.AccountID {
		return false
	}
	ah, _ := s.account(a)
	bh, _ := s.account(b)
	return ah == bh
}
