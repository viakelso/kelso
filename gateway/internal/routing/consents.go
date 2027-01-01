package routing

import (
	"context"
	"encoding/json"
	"errors"

	"google.golang.org/protobuf/encoding/protojson"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// maxConsentSlot bounds the name of a slot in a broker's report.
const maxConsentSlot = 128

// consents stores for whom people agreed to the broker's credentials, in place of what it said before (40 Where it is decided).
// A broker that reports none, a slot that it can't read and a connection that it no longer has change nothing: what is known goes
// on holding. Sign-in availability is a separate complete snapshot, including an explicit unknown when absent.
func consents(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, run int64, rep *brokerv1.StateReport) error {
	r := rep.GetConsents()
	n := int64(r.GetNumber()) //nolint:gosec // a count of reports
	if r == nil || n <= 0 {
		return nil
	}
	var offers []byte
	if r.SignIns != nil {
		var err error
		offers, err = protojson.Marshal(r.SignIns)
		if err != nil {
			return err
		}
	}
	if later, err := q.ConsentsReported(ctx, store.ConsentsReportedParams{WorkspaceID: string(wsp), BrokerID: string(brk), Run: run, Number: n, SignIns: offers}); err != nil || len(later) == 0 {
		return err
	}
	named := make([]string, 0, len(r.GetSlots()))
	var errs []error
	for _, s := range r.GetSlots() {
		if ids.Check(ids.PrefixConnection, s.GetConnectionId()) != nil || s.GetSlot() == "" || len(s.GetSlot()) > maxConsentSlot {
			continue // it names nothing that the gateway knows, and mustn't keep the rest of the report from counting
		}
		named = append(named, s.GetConnectionId()+" "+s.GetSlot())
		if s.GetUnreadable() {
			continue
		}
		b, err := json.Marshal(slotOf(s))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, q.ConsentsPut(ctx, store.ConsentsPutParams{Slot: s.GetSlot(), Consents: b, WorkspaceID: string(wsp),
			ConnectionID: s.GetConnectionId(), BrokerID: string(brk)}))
	}
	var held []string
	for _, o := range rep.GetObjects() {
		if o.GetKind() == "connection" {
			held = append(held, o.GetId())
		}
	}
	return errors.Join(append(errs, q.ConsentsDropOthers(ctx, string(wsp), string(brk), held, named))...)
}

// slotOf reads a slot of the report. What this gateway doesn't know of it counts as the stricter.
func slotOf(r *brokerv1.SlotConsents) appuse.Slot {
	out := appuse.Slot{Mode: appuse.Hosted, Occupied: r.GetOccupied(), Pasted: r.GetPasted(), Caller: appuse.Caller(r.GetCaller()),
		Scopes: brokerlocal.ScopesOf(r.GetScopes(), r.GetNoScopes()), App: appuse.Whose(r.GetApp()), OwnHistories: r.GetOwnHistories()}
	if r.GetStandalone() {
		out.Mode = appuse.Standalone
	}
	for _, c := range r.GetConsents() {
		out.Entries = append(out.Entries, appuse.SlotEntry{Workspace: c.GetWorkspace(), Sole: c.GetSole(), Apps: c.GetApps(),
			Scopes: brokerlocal.ScopesOf(c.GetScopes(), c.GetNoScopes()), Withdrawn: c.GetWithdrawn(), Earlier: c.GetEarlier()})
	}
	return out
}
