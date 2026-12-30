package routing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"time"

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

// auditCeiling audits a change of con's stored ceiling from prev to the record's, in q's transaction, naming the
// connection by its label as the other connection entries do. A first record (no stored ceiling yet) and an
// unchanged one leave no entry.
func (s *State) auditCeiling(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID,
	rec brokerlocal.ConnectionRecord, prev json.RawMessage, label, status string) error {
	if s.audit == nil || len(prev) == 0 {
		return nil
	}
	next := CeilingJSON(rec.Ceiling)
	var a, b any
	if json.Unmarshal(prev, &a) != nil || json.Unmarshal(next, &b) != nil {
		return nil
	}
	if reflect.DeepEqual(dropAbsentFiles(a, b), b) {
		return nil
	}
	f := map[string]any{"connection": rec.ID, "broker": string(brk), "status": status, "actor": "broker:" + string(brk),
		"from": a, "to": b}
	if label != "" {
		f["label"] = label
	}
	return s.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: EventCeilingChanged,
		Time: s.now(), Fields: f})
}

// dropAbsentFiles fills the files field a ceiling stored before it was recorded from the new one, so recording it
// the first time isn't a change.
func dropAbsentFiles(prev, next any) any {
	p, ok1 := prev.(map[string]any)
	n, ok2 := next.(map[string]any)
	if !ok1 || !ok2 {
		return prev
	}
	if _, has := p["files"]; has {
		return prev
	}
	out := make(map[string]any, len(p)+2)
	for k, v := range p {
		out[k] = v
	}
	for _, k := range []string{"files", "max_file_bytes"} {
		if v, ok := n[k]; ok {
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

// BrokerState records one StateReport. It returns the reported digests that aren't of the record the gateway has: the
// hub asks the broker for those records (BrokerRecord).
func (s *State) BrokerState(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, r *brokerv1.StateReport) ([]*brokerv1.ObjectDigest, error) {
	now := s.now()
	var unknown []*brokerv1.ObjectDigest
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		bs, err := q.BrokerGet(ctx, string(wsp), string(brk))
		if err != nil {
			return err
		}
		if len(bs) != 1 {
			return errors.New("routing: state report from an unknown broker")
		}
		var errs []error
		unknown = nil
		for _, c := range r.GetChanges() {
			if c.GetKind() == brokerv1.ChangeProposal_SETTINGS || len(c.GetObject()) == 0 {
				continue
			}
			rec, err := brokerlocal.DecodeRecord(c.GetObject())
			if err != nil || ids.Check(ids.PrefixConnection, rec.ID) != nil {
				errs = append(errs, errors.New("routing: undecodable record in a change outcome"))
				continue
			}
			var prev json.RawMessage
			label := c.GetLabel()
			if rows, err := q.ConnectionGet(ctx, string(wsp), rec.ID); err == nil && len(rows) == 1 && rows[0].ID == rec.ID {
				prev, label = rows[0].StoredCeiling, rows[0].Label
			}
			switch c.GetStatus() {
			case "applied", "clipped", statusAnswered:
				errs = append(errs, Reported(ctx, q, wsp, brk, rec, c.GetObject(), now))
			case "applied_locally":
				errs = append(errs, s.adoptable(ctx, q, wsp, bs[0], rec, c, now))
			default:
				continue
			}
			errs = append(errs, s.auditCeiling(ctx, q, wsp, brk, rec, prev, label, c.GetStatus()))
			errs = append(errs, accountLabel(ctx, q, wsp, rec, c, now))
		}
		// After the changes: the digests are of what the broker holds now, a change may carry an older record.
		for _, o := range r.GetObjects() {
			if o.GetKind() != "connection" || ids.Check(ids.PrefixConnection, o.GetId()) != nil || len(o.GetSha256()) != sha256.Size {
				continue
			}
			known, err := s.digest(ctx, q, wsp, brk, o.GetId(), o.GetSha256(), now)
			errs = append(errs, err)
			if !known {
				unknown = append(unknown, o)
			}
		}
		return errors.Join(errs...)
	})
	if err != nil {
		return nil, err
	}
	return unknown, nil
}

// statusAnswered is the status of a record the gateway asked for, in place of a ChangeOutcome's: the outcome of the change
// that made it was lost.
const statusAnswered = "answered"

// BrokerRecord records the record a broker answered a RecordRequest with, as BrokerState does one in a change's outcome.
func (s *State) BrokerRecord(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, object []byte) error {
	_, err := s.BrokerState(ctx, wsp, brk, &brokerv1.StateReport{Changes: []*brokerv1.ChangeOutcome{{Status: statusAnswered, Object: object}}})
	return err
}

// digest stores the digest of the record brk holds for con. It reports whether the gateway has that record; a connection
// it doesn't have, or has removed, needs none.
func (s *State) digest(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, con string, d []byte, now time.Time) (bool, error) {
	rows, err := q.ConnectionGet(ctx, string(wsp), con)
	if err != nil || len(rows) != 1 || rows[0].ID != con {
		return true, err
	}
	if rows[0].BrokerID != nil && *rows[0].BrokerID != string(brk) {
		// The record is claimed by another broker: never move a connection silently (one record, one broker).
		return true, errTwoBrokers
	}
	have := sha256.Sum256(rows[0].Record)
	known := rows[0].Status == "removed" || bytes.Equal(have[:], d)
	return known, q.ConnectionRecordDigest(ctx, store.ConnectionRecordDigestParams{BrokerID: string(brk), RecordDigest: d,
		Now: now, WorkspaceID: string(wsp), ID: con})
}

var errTwoBrokers = errors.New("routing: two brokers report the same connection")

// Applied stores a record the broker applied as the gateway proposed it, unless the connection has a newer one by now:
// between the broker's answer and this write, another change may have been reported or stored. base is the connection as
// it was read before the proposal. It reports whether rec was stored.
//
// The broker's reports order the changes: the one that carries the proposal's outcome has stored the digest of what the
// broker held by then. If that report could not be stored, nothing may have touched the connection since base.
func Applied(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, base store.Connection,
	rec brokerlocal.ConnectionRecord, obj []byte, now time.Time) (bool, error) {
	rows, err := q.ConnectionGetForUpdate(ctx, string(wsp), base.ID)
	if err != nil || len(rows) != 1 {
		return false, err
	}
	if rows[0].BrokerID != nil && *rows[0].BrokerID != string(brk) {
		return false, errTwoBrokers
	}
	d := sha256.Sum256(obj)
	untouched := bytes.Equal(rows[0].RecordDigest, base.RecordDigest) && rows[0].UpdatedAt.Equal(base.UpdatedAt)
	if !untouched && !bytes.Equal(rows[0].RecordDigest, d[:]) {
		return false, nil
	}
	return true, Reported(ctx, q, wsp, brk, rec, obj, now)
}

// Reported stores a record the broker holds (reported in a change outcome, or applied as the gateway proposed it):
// the record, its digest, the stored ceiling and the pinned account. A local enable or disable of an adopted
// connection is mirrored in its status.
func Reported(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, rec brokerlocal.ConnectionRecord,
	obj []byte, now time.Time) error {
	rows, err := q.ConnectionGet(ctx, string(wsp), rec.ID)
	if err != nil {
		return err
	}
	if len(rows) != 1 || rows[0].ID != rec.ID {
		return nil
	}
	if rows[0].BrokerID != nil && *rows[0].BrokerID != string(brk) {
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
	if err := q.ConnectionReported(ctx, store.ConnectionReportedParams{BrokerID: string(brk), Record: obj,
		RecordDigest: d[:], Config: config, StoredCeiling: CeilingJSON(rec.Ceiling), AccountID: optional(rec.Account), Now: now,
		WorkspaceID: string(wsp), ID: rec.ID}); err != nil {
		return err
	}
	st := rows[0].Status
	if (st == "active" || st == "disabled") && st != rec.Status && (rec.Status == "active" || rec.Status == "disabled") {
		return q.ConnectionSetStatus(ctx, rec.Status, now, string(wsp), rec.ID)
	}
	return nil
}

// accountLabel stores the display label, kind and context a credential change reported for the account it pinned
// (a connection made on the broker host has no other way to tell the gateway who the account is). The label and
// context are the service's text, relayed by the broker: they are cleaned and bounded as an identity
// (view.CleanIdentity); the kind is "person", "bot" or nothing. All are stored only while the connection holds that
// account. The label and context are never matched or authorized on; the kind chooses accounts for an op's actors.
// The admin mark (a Mattermost system admin's token) is the probe's answer as it is now: a warning, never a refusal.
func accountLabel(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, rec brokerlocal.ConnectionRecord,
	c *brokerv1.ChangeOutcome, now time.Time) error {
	label, kind, context := view.OptionalIdentity(c.GetAccountLabel()), view.AccountKind(c.GetAccountKind()),
		view.OptionalIdentity(c.GetAccountContext())
	if label == nil && kind == nil && context == nil && !c.GetAccountAdmin() || rec.Account == "" {
		return nil
	}
	return q.ConnectionSetAccountLabel(ctx, store.ConnectionSetAccountLabelParams{AccountLabel: label,
		AccountKind: kind, AccountContext: context, AccountAdmin: c.GetAccountAdmin(), Now: now, WorkspaceID: string(wsp), ID: rec.ID, AccountID: rec.Account})
}

// adoptable records a connection the local operator created as pending; a record the gateway already knows is
// updated instead (a local edit).
func (s *State) adoptable(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, b store.Broker, rec brokerlocal.ConnectionRecord,
	c *brokerv1.ChangeOutcome, now time.Time) error {
	rows, err := q.ConnectionGet(ctx, string(wsp), rec.ID)
	if err != nil {
		return err
	}
	if len(rows) > 0 {
		return Reported(ctx, q, wsp, core.BrokerID(b.ID), rec, c.GetObject(), now)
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
		BrokerGroupID: b.GroupID, BrokerID: &brk, Config: cfg, Status: "pending", Health: "unknown", Origin: "local",
		AccountID: optional(rec.Account), AppClientID: optional(c.GetAppClientId()), PresetHint: optional(c.GetPreset()),
		Now: now})
	if err != nil {
		return err
	}
	return Reported(ctx, q, wsp, core.BrokerID(brk), rec, c.GetObject(), now)
}
