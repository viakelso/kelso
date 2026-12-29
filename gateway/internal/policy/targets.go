package policy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// TargetCanon canonicalises rule target values with the connectors' own canonicalisers (kit.Op.Targets), so a rule
// value and a request target always compare in the same form: a rule written as targets.repo: ["Acme/API"] matches
// the GitHub target "acme/api" (07 Request descriptor: targets are canonical).
//
// It runs when a policy is compiled, so on save and on every load; the stored document and its hash keep the
// author's spelling. For each targets.<field> of a rule, the candidate ops are those its op.id globs match (all ops
// without op.id), limited to the connectors its connection.connector names. Every candidate op that canonicalises
// the field contributes the canonical form of each value; the rule then matches any of them. A field no candidate
// op canonicalises keeps its values as written. A value that no candidate canonicaliser accepts is an error: the
// rule could never match it.
//
// Canonicalisers run offline: their kit.Ctx refuses requests, so one that needs a service lookup fails, and the
// value is refused. Literal values inside CEL (matchesTarget('field', [...])) are not rewritten, because they are
// part of the expression: one not already in the canonical form is refused at save, with the form to write, and so
// is a list that holds anything but string literals for a canonicalised field (in any rule: a negated call in an
// allow fails open too). These
// checks guard what an author writes; a stored version that fails them (the canonicaliser changed in an upgrade)
// still loads, and the store logs it.
type TargetCanon struct {
	ops []canonOp
}

type canonOp struct {
	connector string
	id        string
	targets   kit.Targets
}

// NewTargetCanon indexes the target canonicalisers of the given connectors.
func NewTargetCanon(conns ...kit.Connector) *TargetCanon {
	t := &TargetCanon{}
	for _, c := range conns {
		for _, op := range c.Ops {
			if ts := kit.Canonicalizers(op); len(ts) > 0 {
				t.ops = append(t.ops, canonOp{connector: c.ID, id: op.Definition().ID, targets: ts})
			}
		}
	}
	return t
}

// errNoCanonicalForm is returned for a value no candidate canonicaliser accepts.
var errNoCanonicalForm = errors.New("no connector op that uses this target accepts the value")

// checkLiterals checks the values of matchesTarget(field, [...]): each must be in canonical form, and a list that
// isn't only string literals (dynamic) is refused when a candidate op canonicalises the field. The values aren't
// echoed: they may be anything, a pasted secret too.
func (t *TargetCanon) checkLiterals(field string, values []string, dynamic bool, ops globs, connectors set) error {
	if dynamic && len(t.canonicalizers(field, ops, connectors)) > 0 {
		return fmt.Errorf("matchesTarget(%q): list string literals only, so they can be checked for canonical form", field)
	}
	for _, v := range values {
		cs, err := t.canonical(field, []string{v}, ops, connectors)
		if err != nil {
			return fmt.Errorf("matchesTarget(%q): a value: %w", field, err)
		}
		if !slices.Contains(cs, v) {
			return fmt.Errorf("matchesTarget(%q): a value is not in canonical form; write %q", field, strings.Join(cs, `" or "`))
		}
	}
	return nil
}

// canonicalizers returns the distinct canonicalisers of the candidate ops for one target field. ops and connectors
// constrain the candidate ops (nil: no constraint).
func (t *TargetCanon) canonicalizers(field string, ops globs, connectors set) []kit.Canonicalizer {
	if t == nil {
		return nil
	}
	var cs []kit.Canonicalizer
	seen := map[uintptr]bool{}
	for _, op := range t.ops {
		c := op.targets[field]
		if c == nil || !connectors.ok(op.connector) || (ops != nil && !ops.match(op.id)) {
			continue
		}
		if p := reflect.ValueOf(c).Pointer(); !seen[p] {
			seen[p] = true
			cs = append(cs, c)
		}
	}
	return cs
}

// canonical returns the canonical forms of a rule's values for one target field. ops and connectors constrain the
// candidate ops (nil: no constraint).
func (t *TargetCanon) canonical(field string, values []string, ops globs, connectors set) ([]string, error) {
	cs := t.canonicalizers(field, ops, connectors)
	if len(cs) == 0 {
		return values, nil
	}
	var out []string
	for _, v := range values {
		found := false
		for _, c := range cs {
			if r, ok := runCanon(c, v); ok {
				found = true
				if !slices.Contains(out, r) {
					out = append(out, r)
				}
			}
		}
		if !found {
			return nil, errNoCanonicalForm
		}
	}
	slices.Sort(out)
	return out, nil
}

// runCanon runs connector code defensively: an error, a panic or an empty result is "not accepted".
func runCanon(c kit.Canonicalizer, v string) (r string, ok bool) {
	defer func() {
		if recover() != nil {
			r, ok = "", false
		}
	}()
	r, err := c(offlineCtx{context.Background()}, v)
	return r, err == nil && r != ""
}

// offlineCtx is the kit.Ctx canonicalisers get at compile time: no connection, no requests.
type offlineCtx struct{ context.Context }

var errOffline = errors.New("policy: canonicalising rule targets can't reach a service")

func (offlineCtx) Request(method, pathTemplate string, opts ...kit.RequestOption) *kit.Request {
	r := &kit.Request{Method: method, PathTemplate: pathTemplate}
	for _, o := range opts {
		o(r)
	}
	return r
}
func (offlineCtx) Do(*kit.Request, any) error                { return errOffline }
func (offlineCtx) DoRaw(*kit.Request) (*kit.Response, error) { return nil, errOffline }
func (offlineCtx) Connection() kit.Connection                { return kit.Connection{} }
