package manifest

import (
	"regexp"
	"slices"
)

// Keep (slack 1.23.0; 09 Items kelso keeps alive) makes the gateway keep alive what a
// successful call of a write op made: an item the service ends by itself at a time unless something renews it (a
// Slack message scheduled far ahead posts at its time). The gateway records the item from the call's output (its id
// field, the input fields of the renew op and the time at field) and, from that time on, runs the renew op on it
// with the input those fields make, until a renewal succeeds. The renew op is a write of the same manifest that keeps
// what it makes through itself (so each renewal is kept in turn) and declares Unkeep of itself (so the item it
// renewed is dropped). An op that ends the item (deleting or sending a draft) declares Unkeep: after it succeeds, or
// finds the item gone (not_found), the gateway drops the item its input names in the field the renew op's Keep.ID
// names. A renewal whose output sets the field Released names (a reason) ends the item instead of renewing it: the
// service says it is no longer kelso's to keep (a draft the person rescheduled to post sooner); the gateway drops it
// and tells the owner why.
//
// End is what the gateway runs on the item, with the renew op's input, when it can keep it no longer (its connection is
// removed, its member leaves): without it the service would do what it scheduled once the renewals stop. The end op is
// a write that keeps nothing and declares Unkeep of the renew op. Acts is the input field that says when the service
// would act by itself, for the people told of an item that couldn't be ended.
type Keep struct {
	Renew string   `json:"renew"` // the renew op's id
	ID    string   `json:"id"`    // the output field naming the item; one of Input
	Input []string `json:"input"` // the output fields that make the renew op's input
	At    string   `json:"at"`    // the output field holding when to renew it (RFC 3339)
	// Released is the output field that, set (a reason), says a renewal released the item instead: optional.
	Released string `json:"released,omitempty"`
	End      string `json:"end"`  // the end op's id
	Acts     string `json:"acts"` // the input field holding when the service acts by itself (RFC 3339)
}

var keepField = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// RenewKeep returns the Keep of the renew op named renew, which an Unkeep of that op ends, and whether it has one.
func (m *Manifest) RenewKeep(renew string) (Keep, bool) {
	for _, op := range m.Ops {
		if op.ID == renew && op.Keep != nil && op.Keep.Renew == renew {
			return *op.Keep, true
		}
	}
	return Keep{}, false
}

// Ends returns the renew op whose items op id ends for the gateway (a Keep's End), "" for any other op.
func (m *Manifest) Ends(id string) string {
	for _, op := range m.Ops {
		if op.Keep != nil && op.Keep.End == id {
			return op.Keep.Renew
		}
	}
	return ""
}

// opKeep lints one op's Keep and Unkeep.
func (l *linter) opKeep(p string, op Op) {
	if (op.Keep != nil || op.Unkeep != "") && op.Kind != KindWrite {
		l.add(p+".keep", "op_keep_read", "only a write op keeps or ends what it makes")
	}
	if k := op.Keep; k != nil {
		fields := append([]string{k.ID, k.At}, k.Input...)
		ok := k.ID != "" && k.At != "" && len(k.Input) > 0 && slices.Contains(k.Input, k.ID) && uniqueNonEmpty(k.Input) &&
			k.Acts != k.ID && slices.Contains(k.Input, k.Acts)
		for _, f := range fields {
			ok = ok && keepField.MatchString(f)
		}
		if k.Released != "" {
			ok = ok && keepField.MatchString(k.Released) && !slices.Contains(fields, k.Released)
		}
		if !ok {
			l.add(p+".keep", "op_keep_fields", "keep names output fields: id and acts (each one of input), input, at, and released (none of them)")
		}
		var renew, end *Op
		for i := range l.m.Ops {
			switch l.m.Ops[i].ID {
			case k.Renew:
				renew = &l.m.Ops[i]
			case k.End:
				end = &l.m.Ops[i]
			}
		}
		if end == nil || end.Kind != KindWrite || end.Keep != nil || end.Unkeep != k.Renew {
			l.add(p+".keep.end", "op_keep_end",
				"keep.end %q names a write op of this connector that keeps nothing and ends what the renew op keeps (unkeep)", k.End)
		}
		if renew == nil || renew.Kind != KindWrite || renew.Keep == nil || renew.Keep.Renew != k.Renew ||
			renew.Unkeep != k.Renew {
			l.add(p+".keep.renew", "op_keep_renew",
				"keep.renew %q names a write op of this connector that keeps what it makes through itself and ends what it renewed (unkeep)", k.Renew)
		}
	}
	if op.Unkeep != "" {
		if _, ok := l.m.RenewKeep(op.Unkeep); !ok {
			l.add(p+".unkeep", "op_unkeep", "unkeep %q names no renew op of this connector (an op whose keep renews through itself)", op.Unkeep)
		}
	}
}
