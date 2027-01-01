package routing

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/view"
	"viakelso.com/kelso/pkg/brokerlocal"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// State applies brokers' StateReports to the connection records (06 Broker-local state): which broker holds each
// record and its digest, the stored (possibly clipped) ceiling and pinned account of records the broker sends back,
// and connections the local operator created (applied_locally), which become pending connections for an admin to
// adopt. It implements tunnelhub.StateSink.
type State struct {
	tx    Tx
	now   func() time.Time
	audit core.AuditLog // optional (WithAudit)
}

// NewState returns a State.
func NewState(tx Tx, clock core.Clock) *State {
	if clock == nil {
		clock = core.SystemClock{}
	}
	return &State{tx: tx, now: clock.Now}
}

// WithAudit makes s audit the ceiling changes broker state reports bring (connection.ceiling_changed): a ceiling the
// broker host's operator set (kelso-broker ceiling apply), or one the broker clipped.
func (s *State) WithAudit(a core.AuditLog) *State {
	s.audit = a
	return s
}

// EventCeilingChanged is the audit event of a connection's ceiling changed at its broker.
const EventCeilingChanged = "connection.ceiling_changed"

// auditCeiling audits a change of con's stored ceiling from prev's to the record's, in q's transaction, naming the
// connection by its label as the other connection entries do. A first record (no stored ceiling yet) and an
// unchanged one leave no entry.
func (s *State) auditCeiling(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID,
	rec brokerlocal.ConnectionRecord, prev store.Connection, label, status string) error {
	if s.audit == nil || len(prev.StoredCeiling) == 0 {
		return nil
	}
	from, to, changed := ceilingChange(prev, rec)
	if !changed {
		return nil
	}
	f := map[string]any{"connection": rec.ID, "broker": string(brk), "status": status, "actor": "broker:" + string(brk),
		"from": from, "to": to}
	if label != "" {
		f["label"] = label
	}
	return s.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: EventCeilingChanged,
		Time: s.now(), Fields: f})
}

// ceilingChange compares the ceiling stored with prev with the record's, both in the API's form with file_hosts, which
// that form leaves out: redirect targets are part of what a ceiling allows. from is nil without a stored ceiling.
func ceilingChange(prev store.Connection, rec brokerlocal.ConnectionRecord) (from, to any, changed bool) {
	next := map[string]any{}
	if json.Unmarshal(CeilingJSON(rec.Ceiling), &next) != nil {
		return nil, nil, false
	}
	if h := entryURLs(rec.Ceiling.FileHosts); h != nil {
		next["file_hosts"] = h
	}
	old := map[string]any{}
	if len(prev.StoredCeiling) == 0 {
		return nil, next, true
	}
	if json.Unmarshal(prev.StoredCeiling, &old) != nil {
		return nil, nil, false
	}
	old = dropAbsentFiles(old, next)
	if r, err := brokerlocal.DecodeRecord(prev.Record); err != nil {
		if h, ok := next["file_hosts"]; ok {
			old["file_hosts"] = h // what the gateway had is not known: no change to tell
		}
	} else if h := entryURLs(r.Ceiling.FileHosts); h != nil {
		old["file_hosts"] = h
	}
	return old, next, !reflect.DeepEqual(old, next)
}

// entryURLs are the URLs of fence entries, sorted, in the types JSON decodes to; nil for none.
func entryURLs(es []brokerlocal.FenceEntry) any {
	if len(es) == 0 {
		return nil
	}
	us := make([]string, 0, len(es))
	for _, e := range es {
		us = append(us, e.URL())
	}
	slices.Sort(us)
	out := make([]any, len(us))
	for i, u := range us {
		out[i] = u
	}
	return out
}

// dropAbsentFiles fills the files field a ceiling stored before it was recorded from the new one, so recording it
// the first time isn't a change.
func dropAbsentFiles(prev, next map[string]any) map[string]any {
	if _, has := prev["files"]; has {
		return prev
	}
	out := maps.Clone(prev)
	for _, k := range []string{"files", "max_file_bytes"} {
		if v, ok := next[k]; ok {
			out[k] = v
		}
	}
	return out
}

// CeilingJSON is a ceiling in the JSON form of the API (the CDDL names), as connections.stored_ceiling holds it.
func CeilingJSON(c brokerlocal.Ceiling) json.RawMessage {
	ops := c.Ops
	if ops == nil {
		ops = []string{}
	}
	m := map[string]any{"access": c.Access, "ops": ops, "raw": c.Raw, "mcp": c.MCP,
		"rate": map[string]uint{"rps": c.Rate.RPS, "burst": c.Rate.Burst, "concurrency": c.Rate.Concurrency}}
	if len(c.RootPrincipals) > 0 {
		m["root_principals"] = c.RootPrincipals
	}
	// The files fields let the pipeline refuse an upload the ceiling can't run before any decision. files is always
	// written, so a ceiling stored before it is told apart (unknown) from one at the default.
	m["files"] = brokerlocal.FilesLevel(c)
	if c.MaxFileBytes != nil {
		m["max_file_bytes"] = *c.MaxFileBytes
	}
	b, _ := json.Marshal(m)
	return b
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// order says whether place p comes before (-1) or after (1) the place the gateway knows c's record from, or is it (0).
func order(p core.RecordPlace, c store.Connection) int {
	return cmp.Or(cmp.Compare(p.Run, c.RecordRun), cmp.Compare(p.Revision, c.RecordRevision))
}

// stopPending reports whether the gateway disabled c and the broker hasn't confirmed the last time it did. What the broker
// sends of c's record is judged by this alone, also when it had said before that it has no such connection.
func stopPending(c store.Connection) bool { return c.Stops > c.StopsConfirmed }

// StopOwed reports whether c's broker is still to be told of the gateway's last stop: it hasn't confirmed it, and has the
// connection as far as the gateway knows. ConnectionsOwed is the same for many.
func StopOwed(c store.Connection) bool { return stopPending(c) && !c.DeletedAtBroker() }

// DisabledAtBroker reports whether nothing can use c at its broker, as far as the gateway knows: it confirmed the gateway's
// last stop, and its record says so, or it has no such connection any more.
func DisabledAtBroker(c store.Connection) bool {
	if c.DeletedAtBroker() {
		return true
	}
	rec, err := brokerlocal.DecodeRecord(c.Record)
	return err == nil && rec.Status == brokerlocal.StatusDisabled && !stopPending(c)
}

// storeTries bounds how often one report or answer is stored: each try can lose to another transaction that adds connections.
const storeTries = 5

// stored runs a transaction that can add connections, and runs it again when another one that adds some ended it. Unique:
// the label of a new connection was taken by another transaction after this one looked.
func stored(try func() (core.RecordFollowUp, error)) (core.RecordFollowUp, error) {
	for n := 1; ; n++ {
		todo, err := try()
		if n == storeTries || !store.IsDeadlock(err) && !store.IsUniqueViolation(err) {
			return todo, err
		}
	}
}

// BrokerState records one StateReport of the broker's run with that number, and returns what it leaves to do at the broker.
func (s *State) BrokerState(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, run int64, r *brokerv1.StateReport) (core.RecordFollowUp, error) {
	return stored(func() (core.RecordFollowUp, error) { return s.brokerState(ctx, wsp, brk, run, r) })
}

func (s *State) brokerState(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, run int64, r *brokerv1.StateReport) (core.RecordFollowUp, error) {
	now := s.now()
	var todo core.RecordFollowUp
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		todo = core.RecordFollowUp{}
		bs, err := q.BrokerLockReport(ctx, string(wsp), string(brk))
		if err != nil {
			return err
		}
		if len(bs) != 1 {
			return errors.New("routing: state report from an unknown broker")
		}
		cons, owners := rowsOf(r)
		if _, err := q.BrokerGroupHold(ctx, string(wsp), bs[0].GroupID); err != nil {
			return err
		}
		if _, err := q.UserHoldAll(ctx, string(wsp), owners); err != nil {
			return err
		}
		// Decided by the whole report, before any of it is stored: each of its changes is judged by the stops owed then.
		started := startedFrom(r)
		lost, err := q.ConnectionsStopLost(ctx, string(wsp), string(brk), run, started)
		if err != nil {
			return err
		}
		if _, err := q.ConnectionLockAll(ctx, string(wsp), append(cons, lost...)); err != nil {
			return err
		}
		if len(lost) > 0 {
			n, err := q.ConnectionsStopAgain(ctx, store.ConnectionsStopAgainParams{Now: now, WorkspaceID: string(wsp), BrokerID: string(brk), Run: run, Started: started})
			if err != nil {
				return err
			}
			if n > 0 && s.audit != nil {
				if err := s.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: EventStoreRestored, Time: now,
					Fields: map[string]any{"broker": string(brk), "connections": n, "actor": "gateway"}}); err != nil {
					return err
				}
			}
		}
		var errs []error
		at := core.PlaceOf(run, r.GetRecordRevision())
		kept := map[string]string{} // the connections active on the host that stay disabled here, with their labels
		for _, c := range r.GetChanges() {
			if c.GetKind() == brokerv1.ChangeProposal_SETTINGS || c.GetKind() == brokerv1.ChangeProposal_SOURCE || len(c.GetObject()) == 0 {
				continue // no connection record: who proposed a source stores what the broker made of it (events.Sources)
			}
			rec, err := brokerlocal.DecodeRecord(c.GetObject())
			if err != nil || ids.Check(ids.PrefixConnection, rec.ID) != nil {
				errs = append(errs, errors.New("routing: undecodable record in a change outcome"))
				continue
			}
			var prev store.Connection
			label := c.GetLabel()
			// Locked: the entry compares with what this record replaces, not with what was there before another write.
			if rows, err := q.ConnectionGetForUpdate(ctx, string(wsp), rec.ID); err != nil {
				// After a change that failed, this says only that the transaction is over: BrokerState needs the first error.
				return errors.Join(append(errs, err)...)
			} else if len(rows) == 1 {
				prev, label = rows[0], rows[0].Label
			}
			own := core.PlaceOf(run, c.GetRecordRevision())
			from := source{at: &own}
			if order(own, prev) <= 0 {
				// Another tunnel was faster. Its report had the digests, but an outcome goes out on one tunnel only: it still
				// counts if its record is the newest.
				if d := sha256.Sum256(c.GetObject()); !bytes.Equal(d[:], prev.RecordDigest) {
					continue
				}
				from = source{}
			}
			switch c.GetStatus() {
			case "applied", "clipped":
				errs = append(errs, reported(ctx, q, wsp, brk, rec, c.GetObject(), from, now))
			case "applied_locally":
				errs = append(errs, s.adoptable(ctx, q, wsp, bs[0], rec, c, from, now))
				active := rec.Status == brokerlocal.StatusActive
				delete(kept, rec.ID)
				if active && stopPending(prev) {
					if prev.StopsNoted < prev.Stops {
						kept[rec.ID] = label
					}
				} else if active && prev.Status == brokerlocal.StatusDisabled {
					errs = append(errs, s.auditStatus(ctx, q, wsp, brk, EventEnabledAtBroker, rec.ID, label))
				}
			default:
				continue
			}
			errs = append(errs, s.auditCeiling(ctx, q, wsp, brk, rec, prev, label, c.GetStatus()))
			errs = append(errs, accountLabel(ctx, q, wsp, rec, run, c, now))
		}
		for _, con := range slices.Sorted(maps.Keys(kept)) {
			errs = append(errs, q.ConnectionStopNoted(ctx, string(wsp), con),
				s.auditStatus(ctx, q, wsp, brk, EventKeptDisabled, con, kept[con]))
		}
		// After the changes: the digests are of what the broker holds now, a change may carry an older record.
		for _, o := range r.GetObjects() {
			if o.GetKind() != "connection" || ids.Check(ids.PrefixConnection, o.GetId()) != nil || len(o.GetSha256()) != sha256.Size {
				continue
			}
			errs = append(errs, s.digest(ctx, q, wsp, brk, o, at, now, &todo))
		}
		// After the changes: one of them can have brought the connection. A connection whose slot isn't named keeps its last
		// scopes: they only decide what is offered, and without the credential the broker refuses the call.
		for _, c := range r.GetCredentials() {
			if c.GetSlot() == brokerlocal.SlotDefault && ids.Check(ids.PrefixConnection, c.GetConnectionId()) == nil {
				errs = append(errs, steady(ctx, q, wsp, brk, run, c, at), q.ConnectionReportScopes(ctx, store.ConnectionReportScopesParams{
					Scopes: brokerlocal.ScopesOf(c.GetScopes(), c.GetNoScopes()), Run: run,
					Revision: c.GetRevision(), Now: now,
					WorkspaceID: string(wsp), ID: c.GetConnectionId(), BrokerID: string(brk)}))
			}
		}
		errs = append(errs, consents(ctx, q, wsp, brk, run, r))
		return errors.Join(errs...)
	})
	if err != nil {
		return core.RecordFollowUp{}, err
	}
	return todo, nil
}

// startedFrom returns a place the broker's store had reached before anything r tells of: that of r, or the one before its
// first change. A change names the write that made it, and none of another run: the broker keeps them in memory. In a run
// after a plain restart it is never before a place the broker named earlier; in a restored store it can be.
func startedFrom(r *brokerv1.StateReport) int64 {
	at := r.GetRecordRevision()
	for _, c := range r.GetChanges() {
		if n := c.GetRecordRevision(); n > 0 && c.GetStatus() != brokerlocal.OutcomeRefused { // a refusal names no write
			at = min(at, n-1)
		}
	}
	return at
}

// rowsOf returns the ids of the connections r can change, and of the users a connection it adds can belong to.
func rowsOf(r *brokerv1.StateReport) (cons, owners []string) {
	for _, c := range r.GetChanges() {
		if rec, err := brokerlocal.DecodeRecord(c.GetObject()); err == nil {
			cons, owners = append(cons, rec.ID), append(owners, rec.Owner)
		}
	}
	for _, o := range r.GetObjects() {
		cons = append(cons, o.GetId())
	}
	for _, c := range r.GetCredentials() {
		cons = append(cons, c.GetConnectionId())
	}
	return only(ids.PrefixConnection, cons), only(ids.PrefixUser, owners)
}

// only returns the well-formed ids with that prefix, each once.
func only(p ids.Prefix, in []string) []string {
	in = slices.DeleteFunc(in, func(id string) bool { return ids.Check(p, id) != nil })
	slices.Sort(in)
	return slices.Compact(in)
}

// removedUntold reports whether c is removed and its broker hasn't confirmed that it is disabled. It is then treated like a
// disabled one until the broker has; after that the gateway is through with it.
func removedUntold(c store.Connection) bool {
	return c.Status == catalog.StatusRemoved && stopPending(c)
}

// disabling is record, disabled, when c is disabled or removed at the gateway and the broker still has to be told: the
// record is active, or the broker hasn't confirmed the last disabling. Otherwise nil.
func disabling(c store.Connection, record []byte) (brokerlocal.ConnectionRecord, []byte) {
	if c.Status != brokerlocal.StatusDisabled && !removedUntold(c) {
		return brokerlocal.ConnectionRecord{}, nil
	}
	rec, err := brokerlocal.DecodeRecord(record)
	if err != nil || rec.Status == brokerlocal.StatusDisabled && !stopPending(c) {
		return brokerlocal.ConnectionRecord{}, nil
	}
	rec.Status = brokerlocal.StatusDisabled
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		return brokerlocal.ConnectionRecord{}, nil
	}
	return rec, obj
}

// Disabling returns the proposal that disables con at brk, or nil when there is nothing to send by now: con isn't disabled
// here any more, the broker has confirmed it or has no such connection, or its kept items are still being ended (KeptHoldsStop). stop is the disabling it is for, which its outcome confirms
// (BrokerDisabled). later: it can't be made yet, because the broker's record isn't known; a caller whose change the broker
// just made may be about to store it.
func (s *State) Disabling(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con string) (p *brokerv1.ChangeProposal, stop int64, later bool, err error) {
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		p, stop, later = nil, 0, false
		rows, err := q.ConnectionGet(ctx, string(wsp), con)
		if err != nil || len(rows) != 1 || rows[0].BrokerID == nil || *rows[0].BrokerID != string(brk) {
			return err
		}
		c := rows[0]
		if c.DeletedAtBroker() {
			return nil
		}
		if d := sha256.Sum256(c.Record); !bytes.Equal(d[:], c.RecordDigest) {
			later = c.Status == brokerlocal.StatusDisabled || removedUntold(c)
			return nil
		}
		// The broker keeps the connection while items kelso made with it are being ended at the service (keeper.Keeper.End):
		// that needs the credential. The keeper sees that the broker is told after.
		if held, err := q.KeptHoldsStop(ctx, string(wsp), con); err != nil || held {
			return err
		}
		if _, obj := disabling(c, c.Record); obj != nil {
			p, stop = &brokerv1.ChangeProposal{Kind: brokerv1.ChangeProposal_NARROW, ConnectionId: con, Object: obj}, c.Stops
		}
		return nil
	})
	return p, stop, later, err
}

// The audit events of what a connection's broker did.
const (
	// EventRecordChanged is a record the broker answered with (BrokerRecord).
	EventRecordChanged = "connection.record_changed"
	// EventDisabledAtBroker is a disabling the broker made later than the gateway (BrokerDisabled).
	EventDisabledAtBroker = "connection.disabled_at_broker"
	// EventDeletedAtBroker is a broker's word that it has no such connection: it was deleted on its host.
	EventDeletedAtBroker = "connection.deleted_at_broker"
	// EventStoreRestored is a broker whose store is from before disablings it had confirmed, so that they are made again.
	EventStoreRestored = "broker.store_restored"
	// EventEnabledAtBroker is an enabling on the broker's host, which enabled the connection here.
	EventEnabledAtBroker = "connection.enabled_at_broker"
	// EventKeptDisabled is a change on the broker's host that has the connection active there and enabled nothing here,
	// because the gateway had disabled it and the broker hadn't confirmed that yet, once for each disabling. The broker's
	// report doesn't say whether the operator meant to enable it or changed something else.
	EventKeptDisabled = "connection.kept_disabled"
)

// auditStatus audits an enabling on the broker's host, or that it didn't count.
func (s *State) auditStatus(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, event, con, label string) error {
	if s.audit == nil {
		return nil
	}
	return s.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: event, Time: s.now(),
		Fields: map[string]any{"connection": con, "label": label, "broker": string(brk), "actor": "broker:" + string(brk)}})
}

// BrokerRecord records the record a broker answered with when it was asked for connection con's, from place at. It is stored
// only if it is from after what the gateway knows, or is the record whose digest the broker reported last: another one
// crossed a newer change, whose report asks again. The outcome of the change that made it was lost, so an entry says what
// the record changes, if anything. It never makes a connection active: whoever disabled it, an answer is no decision to
// enable it.
//
// A connection the gateway doesn't have becomes pending, as one a report adds: that report was lost, and the broker names the
// connection's label only there, so its id stands for it. What the report said of the account is missing too (06 Lost outcomes).
func (s *State) BrokerRecord(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con string, object []byte, at core.RecordPlace) (core.RecordFollowUp, error) {
	rec, err := brokerlocal.DecodeRecord(object)
	if err != nil || rec.ID != con {
		return core.RecordFollowUp{}, errors.New("routing: a broker answered with an undecodable record or another connection's")
	}
	todo, err := stored(func() (core.RecordFollowUp, error) { return s.brokerRecord(ctx, wsp, brk, con, rec, object, at) })
	if store.IsDeleting(err) { // no new connection until the workspace is restored; the broker's next session asks again
		err = fmt.Errorf("%w: %w", core.ErrRecordRefused, err)
	}
	return todo, err
}

func (s *State) brokerRecord(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con string, rec brokerlocal.ConnectionRecord,
	object []byte, at core.RecordPlace) (core.RecordFollowUp, error) {
	d := sha256.Sum256(object)
	var todo core.RecordFollowUp
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		todo = core.RecordFollowUp{}
		if rows, err := q.ConnectionGet(ctx, string(wsp), con); err != nil {
			return err
		} else if len(rows) == 0 {
			if added, err := s.lostAddition(ctx, q, wsp, brk, rec, object, at); err != nil || added {
				return err
			}
		}
		rows, err := q.ConnectionGetForUpdate(ctx, string(wsp), con)
		if err != nil || len(rows) != 1 || rows[0].Status == catalog.StatusRemoved && !stopPending(rows[0]) {
			return err
		}
		prev := rows[0]
		if prev.BrokerID == nil || !mayHold(prev, brk) {
			return errTwoBrokers
		}
		from, expected := source{}, bytes.Equal(prev.RecordDigest, d[:])
		if order(at, prev) > 0 {
			from.at = &at
		} else if !expected {
			return nil
		}
		if _, obj := disabling(prev, object); obj != nil {
			todo.Disable = append(todo.Disable, con)
		}
		known := bytes.Equal(prev.Record, object)
		if known && expected && from.at == nil { // with a newer place it is stored: a change from before that place may still come
			return nil
		}
		if err := reported(ctx, q, wsp, brk, rec, object, from, s.now()); err != nil || known {
			return err
		}
		return s.auditRecord(ctx, q, wsp, brk, prev, rec, d)
	})
	if err != nil {
		return core.RecordFollowUp{}, err
	}
	return todo, nil
}

// lostAddition adds the connection of an answer that the gateway doesn't have, and audits it. It reports false when
// another transaction has added it by now. It locks in the order of a report.
func (s *State) lostAddition(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, rec brokerlocal.ConnectionRecord,
	object []byte, at core.RecordPlace) (bool, error) {
	bs, err := q.BrokerLockReport(ctx, string(wsp), string(brk))
	if err != nil {
		return false, err
	}
	if len(bs) != 1 {
		return false, errors.New("routing: an answer from an unknown broker")
	}
	if _, err := q.BrokerGroupHold(ctx, string(wsp), bs[0].GroupID); err != nil {
		return false, err
	}
	owner := only(ids.PrefixUser, []string{rec.Owner})
	held, err := q.UserHoldAll(ctx, string(wsp), owner)
	if err != nil {
		return false, err
	}
	if rows, err := q.ConnectionGetForUpdate(ctx, string(wsp), rec.ID); err != nil || len(rows) != 0 {
		return false, err
	}
	if rec.Scope == "personal" && len(held) != len(owner) {
		return false, fmt.Errorf("%w: connection %s belongs to a user this workspace doesn't have", core.ErrRecordRefused, rec.ID)
	}
	now := s.now()
	if err := s.adoptable(ctx, q, wsp, bs[0], rec, &brokerv1.ChangeOutcome{Object: object}, source{at: &at}, now); err != nil {
		return false, err
	}
	return true, s.auditRecord(ctx, q, wsp, brk, store.Connection{Label: rec.ID}, rec, sha256.Sum256(object))
}

// auditRecord audits a record a broker answered with: both digests, and every field it changes.
func (s *State) auditRecord(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID,
	prev store.Connection, rec brokerlocal.ConnectionRecord, digest [sha256.Size]byte) error {
	if s.audit == nil {
		return nil
	}
	f := map[string]any{"connection": rec.ID, "label": prev.Label, "broker": string(brk), "status": "answered",
		"actor": "broker:" + string(brk), "to_digest": hex.EncodeToString(digest[:])}
	changes := map[string]any{}
	change := func(name string, from, to any) {
		if !reflect.DeepEqual(from, to) {
			changes[name] = map[string]any{"from": from, "to": to}
		}
	}
	var old brokerlocal.ConnectionRecord // empty: the gateway had none
	if len(prev.Record) > 0 {
		d := sha256.Sum256(prev.Record)
		f["from_digest"] = hex.EncodeToString(d[:])
		var err error
		if old, err = brokerlocal.DecodeRecord(prev.Record); err != nil {
			f["from_undecodable"] = true
		}
	}
	if from, to, changed := ceilingChange(prev, rec); changed {
		changes["ceiling"] = map[string]any{"from": from, "to": to}
	}
	change("fence", fenceURLs(old.Fence), fenceURLs(rec.Fence))
	change("slots", sorted(old.Slots), sorted(rec.Slots))
	change("status", old.Status, rec.Status)
	change("account", old.Account, rec.Account)
	change("account_acts_as", old.AccountActsAs, rec.AccountActsAs)
	change("allow_shared_account", old.AllowSharedAccount != nil && *old.AllowSharedAccount, rec.AllowSharedAccount != nil && *rec.AllowSharedAccount)
	change("major", old.Major, rec.Major)
	change("scope", old.Scope, rec.Scope)
	change("owner", old.Owner, rec.Owner)
	if !maps.Equal(old.Config, rec.Config) {
		changes["config"] = map[string]any{"from": old.Config, "to": rec.Config}
	}
	f["changes"] = changes
	return s.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: EventRecordChanged,
		Time: s.now(), Fields: f})
}

func fenceURLs(fence map[string][]brokerlocal.FenceEntry) map[string]any {
	out := make(map[string]any, len(fence))
	for slot, es := range fence {
		out[slot] = entryURLs(es)
	}
	return out
}

func sorted(s []string) []string {
	out := append([]string{}, s...)
	slices.Sort(out)
	return out
}

// BrokerDisabled records that a broker has made a disabling (Disabling), so that an enabling on its host counts again,
// unless the gateway has disabled the connection once more since, and the record it has now: without that, a report from
// before the disabling could still enable the connection. With d.Entry it is audited: the entry of the disabling itself
// said that the broker wasn't told. With d.Deleted it records that the broker has no such connection (DeletedAtBroker).
func (s *State) BrokerDisabled(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con string, d core.Disabled) error {
	return s.tx(ctx, wsp, func(q *store.Queries) error {
		if d.Deleted {
			_, err := DeletedAtBroker(ctx, q, s.audit, wsp, brk, con, d.Place, s.now())
			return err
		}
		if len(d.Object) != 0 {
			rec, err := brokerlocal.DecodeRecord(d.Object)
			if err != nil {
				return err
			}
			if _, err := Applied(ctx, q, wsp, brk, con, rec, d.Object, d.Place, s.now()); err != nil {
				return err
			}
		}
		if _, err := q.ConnectionStopConfirmed(ctx, store.ConnectionStopConfirmedParams{Stop: d.Stop, Run: d.Place.Run, Revision: d.Place.Revision,
			WorkspaceID: string(wsp), ID: con, BrokerID: string(brk)}); err != nil || !d.Entry || s.audit == nil {
			return err
		}
		rows, err := q.ConnectionGet(ctx, string(wsp), con)
		if err != nil || len(rows) != 1 {
			return err
		}
		return s.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: EventDisabledAtBroker, Time: s.now(),
			Fields: map[string]any{"connection": rows[0].ID, "label": rows[0].Label, "broker": string(brk), "actor": "gateway"}})
	})
}

// DeletedAtBroker records that con's broker has no such connection, as it said at that place in its order
// (core.ChangeOutcome.NoConnection, RecordAnswer.no_connection), and audits it the first time. The broker is owed no
// stop while that holds (store.Connection.DeletedAtBroker), but it confirms none. It reports whether it counts: not from
// another broker than the connection's, and not from before what the gateway knows. log may be nil.
func DeletedAtBroker(ctx context.Context, q *store.Queries, log core.AuditLog, wsp core.WorkspaceID, brk core.BrokerID,
	con string, at core.RecordPlace, now time.Time) (bool, error) {
	rows, err := q.ConnectionGetForUpdate(ctx, string(wsp), con)
	if err != nil || len(rows) != 1 {
		return false, err
	}
	c := rows[0]
	if c.BrokerID == nil || *c.BrokerID != string(brk) || at == (core.RecordPlace{}) || order(at, c) < 0 {
		return false, nil
	}
	if err := q.ConnectionDeletedAtBroker(ctx, store.ConnectionDeletedAtBrokerParams{Run: at.Run, Revision: at.Revision, Now: now,
		WorkspaceID: string(wsp), ID: c.ID, BrokerID: string(brk)}); err != nil {
		return false, err
	}
	if c.DeletedAtBroker() || log == nil {
		return true, nil
	}
	return true, log.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: EventDeletedAtBroker, Time: now,
		Fields: map[string]any{"connection": c.ID, "label": c.Label, "broker": string(brk), "actor": "broker:" + string(brk)}})
}

// digest stores the digest o of the record brk holds, and adds to todo what follows: a record to ask for, or a disabling
// the broker doesn't have. A connection the gateway has removed and its broker disabled needs neither. One the gateway
// doesn't have at all was added on the host by a change whose report was lost: a removed one keeps its row.
func (s *State) digest(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, o *brokerv1.ObjectDigest,
	at core.RecordPlace, now time.Time, todo *core.RecordFollowUp) error {
	con, d := o.GetId(), o.GetSha256()
	rows, err := q.ConnectionGetForUpdate(ctx, string(wsp), con)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		todo.Unknown = append(todo.Unknown, o)
		return nil
	}
	c := rows[0]
	if !mayHold(c, brk) {
		// The record is claimed by another broker: never move a connection silently (one record, one broker).
		return errTwoBrokers
	}
	if order(at, c) < 0 {
		return nil
	}
	have := sha256.Sum256(c.Record)
	known := bytes.Equal(have[:], d)
	rec, off := disabling(c, c.Record)
	switch {
	case c.Status == catalog.StatusRemoved && !stopPending(c):
	case known && off != nil:
		todo.Disable = append(todo.Disable, con)
	case !known && off != nil && sha256.Sum256(off) == [sha256.Size]byte(d):
		// The broker made exactly the gateway's disabling: the record is known without its answer.
		return reported(ctx, q, wsp, brk, rec, off, source{at: &at}, now)
	case !known:
		todo.Unknown = append(todo.Unknown, o)
	}
	return q.ConnectionRecordDigest(ctx, store.ConnectionRecordDigestParams{BrokerID: string(brk), RecordDigest: d,
		Run: at.Run, Revision: at.Revision, Now: now, WorkspaceID: string(wsp), ID: con})
}

var errTwoBrokers = errors.New("routing: a broker reports a connection that isn't its own")

// mayHold reports whether brk may hold c: no other broker does, and it isn't a browser profile, which none ever does (38).
func mayHold(c store.Connection, brk core.BrokerID) bool {
	return c.BrowserHostID == nil && c.BrowserProviderID == nil && (c.BrokerID == nil || *c.BrokerID == string(brk))
}

// Applied stores a record the broker applied to con as the gateway proposed it, unless the connection has a newer one by
// now: between the broker's answer and this write, another change may have been reported or stored. It reports whether rec
// was stored.
//
// at is the change's place in the broker's order: a record from after what the gateway knows is stored, another one only if
// its digest is the one the broker reported last. A caller whose record the broker had already, so that nothing was
// proposed, has no place: it gives the zero one.
func Applied(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, con string,
	rec brokerlocal.ConnectionRecord, obj []byte, at core.RecordPlace, now time.Time) (bool, error) {
	rows, err := q.ConnectionGetForUpdate(ctx, string(wsp), con)
	if err != nil || len(rows) != 1 {
		return false, err
	}
	if !mayHold(rows[0], brk) {
		return false, errTwoBrokers
	}
	if order(at, rows[0]) > 0 {
		return true, reported(ctx, q, wsp, brk, rec, obj, source{at: &at}, now)
	}
	if d := sha256.Sum256(obj); !bytes.Equal(rows[0].RecordDigest, d[:]) {
		return false, nil
	}
	return true, reported(ctx, q, wsp, brk, rec, obj, source{}, now)
}

// Reported stores a record the broker holds. It enables nothing.
func Reported(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, rec brokerlocal.ConnectionRecord,
	obj []byte, now time.Time) error {
	return reported(ctx, q, wsp, brk, rec, obj, source{}, now)
}

// source is where a record comes from. enable: a record with the status active also enables a disabled connection. at is the
// place of the change, the answer or the report that brought it; nil leaves the connection's as it is.
type source struct {
	enable bool
	at     *core.RecordPlace
}

// reported stores a record the broker holds (reported in a change outcome, or applied as the gateway proposed it): the
// record, its digest, the stored ceiling and the pinned account. A record with the status disabled disables the connection;
// one with active leaves it as it is without from.enable, since it may be older than a disabling at the gateway.
func reported(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, rec brokerlocal.ConnectionRecord,
	obj []byte, from source, now time.Time) error {
	rows, err := q.ConnectionGetForUpdate(ctx, string(wsp), rec.ID)
	if err != nil {
		return err
	}
	if len(rows) != 1 || rows[0].ID != rec.ID {
		return nil
	}
	if !mayHold(rows[0], brk) {
		return errTwoBrokers
	}
	d := sha256.Sum256(obj)
	// The record's config is what the broker holds: a setting the local operator changed (`kelso-broker connection
	// set --config`) reaches the op code that reads the stored config, as it reaches the admin's view of the record.
	cfg := rec.Config
	if cfg == nil {
		cfg = map[string]string{}
	}
	config, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	major := int32(min(rec.Major, 1<<20))
	var run, revision *int64
	if from.at != nil {
		run, revision = &from.at.Run, &from.at.Revision
	}
	if err := q.ConnectionReported(ctx, store.ConnectionReportedParams{Run: run, Revision: revision, BrokerID: string(brk), Record: obj,
		RecordDigest: d[:], Config: config, ConnectorMajor: &major, StoredCeiling: CeilingJSON(rec.Ceiling), AccountID: optional(rec.Account),
		AccountActsAs: optional(rec.AccountActsAs), Moved: toAnotherServer(rows[0].Record, rec), Now: now, WorkspaceID: string(wsp),
		ID: rec.ID}); err != nil {
		return err
	}
	const active, disabled = brokerlocal.StatusActive, brokerlocal.StatusDisabled
	st := rows[0].Status
	if st == active && rec.Status == disabled || from.enable && st == disabled && rec.Status == active {
		return q.ConnectionSetStatus(ctx, rec.Status, now, string(wsp), rec.ID)
	}
	return nil
}

// toAnotherServer reports whether rec takes the connection whose record was obj to another server, where an account id can be
// another person's (06 Account pin and the account index): that of the first default fence entry, by another config. A new
// major that reaches the same service at another address is no other server.
func toAnotherServer(obj []byte, rec brokerlocal.ConnectionRecord) bool {
	was, err := brokerlocal.DecodeRecord(obj)
	if err != nil || maps.Equal(was.Config, rec.Config) {
		return false
	}
	from, to := was.Fence[brokerlocal.SlotDefault], rec.Fence[brokerlocal.SlotDefault]
	return len(from) > 0 && len(to) > 0 && from[0].Server() != to[0].Server()
}

// accountLabel stores the display label, kind and context a credential change reported for the account it pinned
// (a connection made on the broker host has no other way to tell the gateway who the account is). The label and
// context are the service's text, relayed by the broker: they are cleaned and bounded as an identity
// (view.CleanIdentity); the kind is "person", "bot" or nothing. All are stored only while the connection holds that
// account. The label and context are never matched or authorized on; the kind chooses accounts for an op's actors.
// The admin mark (a Mattermost system admin's token) is the probe's answer as it is now: a warning, never a refusal.
func accountLabel(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, rec brokerlocal.ConnectionRecord,
	run int64, c *brokerv1.ChangeOutcome, now time.Time) error {
	label, kind, context := view.OptionalIdentity(c.GetAccountLabel()), view.AccountKind(c.GetAccountKind()),
		view.OptionalIdentity(c.GetAccountContext())
	actsAs := optional(c.GetAccountActsAs())
	if label == nil && kind == nil && context == nil && actsAs == nil && !c.GetAccountAdmin() || rec.Account == "" {
		return nil
	}
	return q.ConnectionSetAccountLabel(ctx, store.ConnectionSetAccountLabelParams{AccountLabel: label,
		AccountKind: kind, AccountContext: context, AccountActsAs: actsAs, Run: run, Revision: c.GetCredentialRevision(), AccountAdmin: c.GetAccountAdmin(), Now: now, WorkspaceID: string(wsp), ID: rec.ID, AccountID: rec.Account})
}

// steady stores what the broker says of the account id c names: whether it is the account's own. A report from before the
// record the gateway knows can speak of the account the connection had then.
func steady(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, run int64,
	c *brokerv1.CredentialSlotState, at core.RecordPlace) error {
	rows, err := q.ConnectionGetForUpdate(ctx, string(wsp), c.GetConnectionId())
	if err != nil || len(rows) != 1 || rows[0].BrokerID == nil || *rows[0].BrokerID != string(brk) || order(at, rows[0]) < 0 {
		return err
	}
	return q.ConnectionSetSteady(ctx, store.ConnectionSetSteadyParams{Steady: c.AccountIdSteady, AccountID: c.GetAccountId(),
		Run: run, Revision: c.GetRevision(), WorkspaceID: string(wsp), ID: c.GetConnectionId()})
}

// adoptable records a connection the local operator created as pending; a record the gateway already knows is
// updated instead (a local edit). An edit that enables it enables the connection here too, unless the gateway disabled it and
// the broker hasn't confirmed that.
func (s *State) adoptable(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, b store.Broker, rec brokerlocal.ConnectionRecord,
	c *brokerv1.ChangeOutcome, from source, now time.Time) error {
	rows, err := q.ConnectionGet(ctx, string(wsp), rec.ID)
	if err != nil {
		return err
	}
	if len(rows) > 0 {
		from.enable = !stopPending(rows[0])
		return reported(ctx, q, wsp, core.BrokerID(b.ID), rec, c.GetObject(), from, now)
	}
	if rec.Connector == core.ConnectorBrowser {
		return errors.New("routing: a broker reports a browser profile")
	}
	label := c.GetLabel()
	if label == "" || len(label) > 64 {
		label = rec.ID
	}
	if taken, err := q.ConnectionGet(ctx, string(wsp), label); err != nil {
		return err
	} else if len(taken) > 0 {
		label = rec.ID // the admin picks the label at adoption
	}
	scope := "shared"
	var owner *string
	if rec.Scope == "personal" && ids.Check(ids.PrefixUser, rec.Owner) == nil {
		scope, owner = "personal", &rec.Owner
	}
	cfg, _ := json.Marshal(rec.Config)
	brk := b.ID
	_, err = q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: string(wsp), ID: rec.ID, Label: label,
		Connector: rec.Connector, ConnectorMajor: int32(min(rec.Major, 1<<20)), Scope: scope, OwnerUserID: owner,
		BrokerGroupID: &b.GroupID, BrokerID: &brk, Config: cfg, Status: "pending", Health: "unknown", Origin: "local",
		AccountID: optional(rec.Account), AppClientID: optional(c.GetAppClientId()), PresetHint: optional(c.GetPreset()),
		Now: now})
	if err != nil {
		return err
	}
	return reported(ctx, q, wsp, core.BrokerID(brk), rec, c.GetObject(), from, now)
}
