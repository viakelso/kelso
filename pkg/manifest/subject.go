package manifest

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// How an event's subject
// becomes the input of the ops that act on its item. A subscriber receives subject.id in the service's own id
// grammar ("the issue's global id"), which no op takes as input; subject.args gives the canonical op input fields
// that address the item ({"project": 42, "iid": 118}), so an app turns an event into a comment, a status change or
// a reaction without parsing ids. The gateway also keys kelso's own writes by the same fields, so an event on an
// item kelso wrote to can say which chain wrote it (actor.via).

// MaxSubjectArgs bounds the fields of a subject, MaxSubjectOps the ops it names.
const (
	MaxSubjectArgs = 8
	MaxSubjectOps  = 32
	// MaxSubjectID bounds the grammar text.
	MaxSubjectID = 300
)

// WatchSubject is a watch kind's subject declaration.
type WatchSubject struct {
	// ID documents the grammar of subject.id for the kind (plain text, at most MaxSubjectID bytes): which service
	// id it is and how it is spelled ("the issue's global numeric id, not its number").
	ID string `json:"id"`
	// Args maps each op input field that addresses the item to the source of its value: "{args.<name>}", a
	// canonical argument of the watch, or a JSON pointer ("/number") into the event's item, which has the kind's
	// read op output shape (one element of its items). Empty when no op of the connector addresses the item.
	Args map[string]string `json:"args,omitempty"`
	// Ops are the ops whose input addresses the item by exactly these fields, each with the same name and type; the
	// conformance kit checks them against the connector's input schemas. An entry is an op id (every version of
	// this manifest) or "<id>@<version>" (that version only: an op whose versions name a field differently).
	Ops []string `json:"ops,omitempty"`
}

// SubjectOp parses an entry of WatchSubject.Ops: the op id, and its version (0 for every version). ok is false
// for an entry that is neither an op id nor a valid "<id>@<version>".
func SubjectOp(s string) (id string, version int, ok bool) {
	if !strings.Contains(s, "@") {
		return s, 0, s != ""
	}
	id, version, err := ParseOpRef(s)
	return id, version, err == nil
}

// SubjectSource is one parsed source of a subject field.
type SubjectSource struct {
	Arg     string // the watch argument's name, for "{args.<name>}"
	Pointer string // the JSON pointer into the item, otherwise
}

// ParseSubjectSource parses a subject field's source.
func ParseSubjectSource(s string) (SubjectSource, bool) {
	if name, ok := strings.CutPrefix(s, "{args."); ok {
		name, ok = strings.CutSuffix(name, "}")
		if !ok || !argNameRE.MatchString(name) {
			return SubjectSource{}, false
		}
		return SubjectSource{Arg: name}, true
	}
	if s == "" || !validPointer(s) {
		return SubjectSource{}, false
	}
	return SubjectSource{Pointer: s}, true
}

// subjects lints every watch kind's subject: a grammar text, valid field names and sources, and ops of this
// manifest. Findings: watch_subject_id, watch_subject_args, watch_subject_source, watch_subject_ops,
// watch_subject_op_unknown.
func (l *linter) subjects() {
	ids := map[string]bool{}
	for _, op := range l.m.Ops {
		ids[op.ID] = true
		ids[OpRef(op)] = true
	}
	for _, name := range slices.Sorted(maps.Keys(l.m.Watches)) {
		s := l.m.Watches[name].Subject
		if s == nil {
			continue
		}
		p := "watches." + name + ".subject"
		if s.ID == "" || len(s.ID) > MaxSubjectID || strings.ContainsAny(s.ID, "\x00\r\n") {
			l.add(p+".id", "watch_subject_id", "id documents the subject id's grammar in one line of at most %d bytes", MaxSubjectID)
		}
		if len(s.Args) > MaxSubjectArgs || (len(s.Args) == 0) != (len(s.Ops) == 0) {
			l.add(p+".args", "watch_subject_args", "args (at most %d) and ops come together", MaxSubjectArgs)
		}
		for _, f := range slices.Sorted(maps.Keys(s.Args)) {
			if !argNameRE.MatchString(f) {
				l.add(p+".args."+f, "watch_subject_args", "a subject field is an op input field name")
			}
			if _, ok := ParseSubjectSource(s.Args[f]); !ok {
				l.add(p+".args."+f, "watch_subject_source", "a source is {args.<name>} or a JSON pointer into the item")
			}
		}
		if len(s.Ops) > MaxSubjectOps {
			l.add(p+".ops", "watch_subject_ops", "at most %d ops", MaxSubjectOps)
		}
		seen, versioned := map[string]bool{}, map[string]bool{}
		for i, ref := range s.Ops {
			id, _, ok := SubjectOp(ref)
			switch {
			case seen[ref] || seen[id] || ref == id && versioned[id]:
				l.add(fmt.Sprintf("%s.ops[%d]", p, i), "watch_subject_ops", "op %q is named twice", ref)
			case !ok || !ids[ref]:
				l.add(fmt.Sprintf("%s.ops[%d]", p, i), "watch_subject_op_unknown", "op %q is not an op of this manifest", ref)
			}
			seen[ref] = true
			if ref == id {
				seen[id] = true // a bare id covers every version
			} else {
				versioned[id] = true
			}
		}
	}
}
