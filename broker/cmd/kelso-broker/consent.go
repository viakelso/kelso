package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

type slotConsentsJSON struct {
	Connection string        `json:"connection"`
	Connector  string        `json:"connector"`
	Slot       string        `json:"slot"`
	Credential string        `json:"credential"` // "token" | "oauth2" | "none" | "unreadable"
	App        *appJSON      `json:"app,omitempty"`
	Consents   []consentJSON `json:"consents"`
	Note       string        `json:"note,omitempty"`
}

type appJSON struct {
	ClientID string `json:"client_id"`
	ID       string `json:"id,omitempty"`
}

type consentJSON struct {
	For     string `json:"for"` // "workspace" | "product"
	Product string `json:"product,omitempty"`
	State   string `json:"state"`  // "active" | "withdrawn"
	Number  uint64 `json:"number"` // of a withdrawal without a consent, the last number it holds for
	At      string `json:"at,omitempty"`
	Account string `json:"account,omitempty"`
	// Scopes are the ones granted for this consumer; absent when they aren't known.
	Scopes *[]string `json:"scopes,omitempty"`
}

func consentList(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in connectionArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	slots, err := a.state.Consents(ctx, in.Connection)
	if err != nil {
		return nil, err
	}
	out := []slotConsentsJSON{}
	for _, x := range slots {
		out = append(out, slotConsentsOf(x))
	}
	return out, nil
}

func slotConsentsOf(x state.SlotConsents) slotConsentsJSON {
	j := slotConsentsJSON{Connection: x.Connection, Connector: x.Connector, Slot: x.Slot, Credential: x.Kind, Consents: []consentJSON{}}
	if x.App != nil {
		j.App = &appJSON{ClientID: x.App.Client, ID: x.App.ID}
	}
	own := false
	for _, e := range x.Consents {
		c := consentJSON{For: e.Consumer.Kind, Product: e.Consumer.ID, State: "active", Number: e.Generation, Account: e.Account}
		if e.Withdrawn {
			c.State = "withdrawn"
		}
		if e.At > 0 {
			c.At = time.UnixMilli(e.At).UTC().Format(time.RFC3339)
		}
		if s := brokerlocal.ScopesOf(e.Scopes, e.NoScopes); s != nil {
			c.Scopes = &s
		}
		own = own || !e.Earlier
		j.Consents = append(j.Consents, c)
	}
	switch {
	case x.Unreadable:
		j.Credential, j.Note = "unreadable", "not everything recorded here can be read, so consents may be missing"
	case x.Kind == "":
		j.Credential = "none"
	case x.Kind == store.KindToken:
		j.Note = "a pasted token: consent to everything it can do, of the workspace or, if an app manages it, of that app's product. Only a withdrawal listed here refuses anybody"
	case !own:
		j.Note = "nobody's consent was recorded with this sign-in. Only a withdrawal listed here refuses anybody"
	}
	return j
}

type consentWithdrawArgs struct {
	Connection string `json:"connection"`
	Slot       string `json:"slot"`
	Product    string `json:"product,omitempty"`
	Workspace  bool   `json:"workspace,omitempty"`
	UpTo       uint64 `json:"up_to,omitempty"`
}

func (in consentWithdrawArgs) check() error {
	if in.Connection == "" {
		return usagef("consent withdraw: --connection is required")
	}
	if in.Workspace == (in.Product != "") {
		return usagef("consent withdraw: give either --product or --workspace")
	}
	return nil
}

func consentWithdraw(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in consentWithdrawArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := in.check(); err != nil {
		return nil, err
	}
	whose := store.Workspace
	if in.Product != "" {
		whose = store.Consumer{Kind: store.ConsumerProduct, ID: in.Product}
	}
	w, err := a.state.WithdrawConsent(ctx, in.Connection, in.Slot, whose, in.UpTo)
	if err != nil {
		return nil, err
	}
	a.notify()
	listed := in.Workspace
	if l, err := a.state.HostList(); err == nil {
		for _, p := range l.Products {
			listed = listed || p.ID == in.Product
		}
	} else {
		listed = true // it can't be told, and withdrawnText would claim the opposite
	}
	return withdrawnText(in, w, listed), nil
}

// withdrawnText says what the withdrawal did, and what it didn't do that somebody may expect.
func withdrawnText(in consentWithdrawArgs, w state.Withdrawal, listed bool) string {
	who, flag := "the workspace", "--workspace"
	if in.Product != "" {
		who, flag = "product "+in.Product, "--product "+in.Product
	}
	var b strings.Builder
	fmt.Fprintf(&b, "withdrawn: the consent for %s to the %s credential of %s, up to number %d", who, in.Slot, in.Connection, w.UpTo)
	switch {
	case w.Newer:
		fmt.Fprintf(&b, "\nWARNING: there is a newer consent for %s, and it still holds. To withdraw that too, run this without --up-to", who)
	case w.Unreadable: // also without --up-to: somebody may have signed in since the withdrawal was stored
		fmt.Fprintf(&b, "\nWARNING: the credential can't be read, so it isn't known whether a newer consent for %s holds. "+
			"The withdrawal is stored; look with consent list", who)
	default:
		fmt.Fprintf(&b, "\n%s is refused this credential until somebody signs in for it again", strings.ToUpper(who[:1])+who[1:])
		if w.PasteEnds {
			b.WriteString(" or pastes a token")
		}
	}
	if !listed {
		fmt.Fprintf(&b, "\nWARNING: the host's list has no product %s. Check its id with consent list and host-list show", in.Product)
	} else if !w.Had && !w.Unreadable {
		fmt.Fprintf(&b, "\nThe credential had no consent for %s", who)
	}
	fmt.Fprintf(&b, "\nThe service isn't told, and the credential stays here. If you restore this broker from a copy made before now, "+
		"withdraw again: kelso-broker consent withdraw --connection %s --slot %s %s --up-to %d", in.Connection, in.Slot, flag, w.UpTo)
	return b.String()
}
