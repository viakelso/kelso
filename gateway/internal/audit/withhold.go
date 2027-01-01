package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
)

// memberSlots lists in an entry's content the credential slots its call could use (core.Origin.Slots).
const memberSlots = "slots"

// AddOrigin names in f for whom the content the entry tells of came, and by which slots of the connection's credentials if
// not its own. By it Withholding decides.
func AddOrigin(f map[string]any, o core.Origin) {
	if o.Consumer != "" {
		f["consumer"] = o.Consumer
	}
	if len(o.Slots) > 0 {
		f[memberSlots] = o.Slots
	}
}

// Withholding returns r without the content of entries whose consumer may no longer use the credential that it came by (40
// Where it is decided). Such an entry says so and why (core.AuditRecord.Withheld), and keeps what stays when its content is
// deleted (12 What stays). The log itself is unchanged: the content is shown again once somebody agrees again.
func Withholding(r core.AuditReader, permits consents.Checker) core.AuditReader {
	return withholding{AuditReader: r, permits: permits}
}

type withholding struct {
	core.AuditReader
	permits consents.Checker
}

// List implements core.AuditReader.
func (w withholding) List(ctx context.Context, wsp core.WorkspaceID, q core.AuditQuery) (core.AuditPage, error) {
	pg, err := w.AuditReader.List(ctx, wsp, q)
	if err != nil {
		return pg, err
	}
	known := map[string]error{}
	for i := range pg.Items {
		if pg.Items[i], err = w.view(ctx, wsp, pg.Items[i], known); err != nil {
			return core.AuditPage{}, err
		}
	}
	return pg, nil
}

// ApprovalEvidence implements core.AuditReader. A decision's statement describes the call and its targets, and the evidence
// holds the statement.
func (w withholding) ApprovalEvidence(ctx context.Context, wsp core.WorkspaceID, apr core.ApprovalID) (core.ApprovalEvidence, error) {
	ev, err := w.AuditReader.ApprovalEvidence(ctx, wsp, apr)
	if err != nil {
		return ev, err
	}
	known := map[string]error{}
	for i := range ev.Decisions {
		d := &ev.Decisions[i]
		if d.Entry, err = w.view(ctx, wsp, d.Entry, known); err != nil {
			return core.ApprovalEvidence{}, err
		}
		if d.Entry.Withheld != nil {
			d.Statement, d.Evidence = nil, nil
		}
	}
	return ev, nil
}

// view is r as Withholding shows it. known holds the answers of one read.
func (w withholding) view(ctx context.Context, wsp core.WorkspaceID, r core.AuditRecord, known map[string]error) (core.AuditRecord, error) {
	e, ok, err := parts(r)
	if err != nil {
		return core.AuditRecord{}, err
	}
	_, split := e.entry["content_commit"]
	if !ok || split && len(e.content) == 0 {
		return r, nil
	}
	o, err := originOf(r, e)
	if err != nil {
		return core.AuditRecord{}, err
	}
	if o.Connection == "" || o.Consumer == "" {
		return r, nil
	}
	key := string(o.Connection) + " " + o.Consumer + " " + strings.Join(o.Slots, " ")
	refused, seen := known[key]
	if !seen {
		refused = w.permits(ctx, wsp, o)
		known[key] = refused
	}
	if refused == nil {
		return r, nil
	}
	why := consents.Withheld(refused)
	if why == nil {
		return core.AuditRecord{}, fmt.Errorf("audit: for whom an entry's content is: %w", refused)
	}
	if split {
		e.content = nil
		e.entry["redacted"] = true
	} else {
		e = metadataOnly(e) // version 1 has everything in one part
	}
	r = redacted(r, e)
	r.Withheld = why
	return r, nil
}

// originOf is what r's content came by. What its call needed isn't asked: the log tells of a call that was made.
func originOf(r core.AuditRecord, e shownEntry) (core.Origin, error) {
	var in, of struct {
		Connection core.ConnectionID `json:"connection"`
		Consumer   string            `json:"consumer"`
		Slots      []string          `json:"slots"`
	}
	if err := json.Unmarshal(r.Entry, &in); err != nil {
		return core.Origin{}, fmt.Errorf("audit: for whom an entry's content is: %w", err)
	}
	if len(e.content) > 0 {
		if err := json.Unmarshal(r.Content, &of); err != nil {
			return core.Origin{}, fmt.Errorf("audit: for whom an entry's content is: %w", err)
		}
	}
	o := core.Origin{Connection: in.Connection, Consumer: in.Consumer, Slots: append(in.Slots, of.Slots...), Scopes: []string{}}
	if o.Connection == "" {
		o.Connection = of.Connection
	}
	if o.Consumer == "" {
		o.Consumer = of.Consumer
	}
	return o, nil
}
