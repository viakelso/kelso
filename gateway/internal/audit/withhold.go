package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
)

// memberSlots lists in an entry's content the credential slots that it came by (core.Origin.Slots).
const memberSlots = "slots"

// AddOrigin names in f for whom the content the entry tells of came, and by which slots of the connection's credentials if
// not its own. By it Withholding decides.
func AddOrigin(f map[string]any, o core.Origin) {
	if o.Consumer != "" {
		f["consumer"] = o.Consumer
	}
	AddSlots(f, o.Slots)
}

// AddSlots names in f only the slots, in place of any it has.
func AddSlots(f map[string]any, slots []string) {
	delete(f, memberSlots)
	if len(slots) > 0 {
		f[memberSlots] = slots
	}
}

// Withholding returns r without the content of entries whose consumer withdrew from the credential that it came by (40 Where it is
// decided). Such an entry says so and why (core.AuditRecord.Withheld), and keeps what stays when its content is deleted (12 What
// stays). The log itself is unchanged: the content is shown again once somebody agrees again.
func Withholding(r core.AuditReader, known consents.Loader) core.AuditReader {
	return withholding{AuditReader: r, known: known}
}

type withholding struct {
	core.AuditReader
	known consents.Loader
}

// List implements core.AuditReader.
func (w withholding) List(ctx context.Context, wsp core.WorkspaceID, q core.AuditQuery) (core.AuditPage, error) {
	pg, err := w.AuditReader.List(ctx, wsp, q)
	if err != nil {
		return pg, err
	}
	if pg.Items, err = w.view(ctx, wsp, pg.Items); err != nil {
		return core.AuditPage{}, err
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
	entries := make([]core.AuditRecord, len(ev.Decisions))
	for i, d := range ev.Decisions {
		entries[i] = d.Entry
	}
	if entries, err = w.view(ctx, wsp, entries); err != nil {
		return core.ApprovalEvidence{}, err
	}
	for i := range ev.Decisions {
		d := &ev.Decisions[i]
		if d.Entry = entries[i]; d.Entry.Withheld != nil {
			d.Statement, d.Evidence = nil, nil
		}
	}
	return ev, nil
}

// view is rs as Withholding shows them. It asks for the consents of all their connections at once.
func (w withholding) view(ctx context.Context, wsp core.WorkspaceID, rs []core.AuditRecord) ([]core.AuditRecord, error) {
	type asked struct {
		at    int
		entry shownEntry
		split bool // its content is a part of its own
		of    core.Origin
	}
	var all []asked
	cons := map[core.ConnectionID]bool{}
	for i, r := range rs {
		e, ok, err := parts(r)
		if err != nil {
			return nil, err
		}
		_, split := e.entry["content_commit"]
		if !ok || split && len(e.content) == 0 {
			continue
		}
		o, err := originOf(r, e)
		if err != nil {
			return nil, err
		}
		if o.Connection != "" && o.Consumer != "" {
			all, cons[o.Connection] = append(all, asked{i, e, split, o}), true
		}
	}
	if len(all) == 0 {
		return rs, nil
	}
	known, err := w.known(ctx, wsp, slices.Sorted(maps.Keys(cons))...)
	if err != nil {
		return nil, fmt.Errorf("audit: for whom the entries' content is: %w", err)
	}
	out := slices.Clone(rs)
	for _, x := range all {
		err := known.Kept(x.of)
		if err == nil {
			continue
		}
		why := consents.Withheld(err)
		if why == nil {
			return nil, fmt.Errorf("audit: for whom an entry's content is: %w", err)
		}
		e := x.entry
		if x.split {
			e.content = nil
			e.entry["redacted"] = true
		} else {
			e = metadataOnly(e) // version 1 has everything in one part
		}
		out[x.at] = redacted(out[x.at], e)
		out[x.at].Withheld = why
	}
	return out, nil
}

// originOf is what r's content came by.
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
	o := core.Origin{Connection: in.Connection, Consumer: in.Consumer, Slots: append(in.Slots, of.Slots...)}
	if o.Connection == "" {
		o.Connection = of.Connection
	}
	if o.Consumer == "" {
		o.Consumer = of.Consumer
	}
	return o, nil
}
