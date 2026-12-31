package policy

import (
	"cmp"
	"slices"
	"strings"

	"github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/operators"
	"github.com/google/cel-go/common/types"

	"viakelso.com/kelso/gateway/internal/core"
)

// conditionByID rewrites a condition that compares connection.label with the names of connections into one that compares
// connection.id with their ids. It converts only what surely means the same: connection.label == "x", != "x" and
// in ["x", …], where each x is the present name of one connection. problem says why a condition can't be converted, and
// what to write instead. A condition that doesn't read the label comes back as it is.
func conditionByID(when string, cons []ConnectionName) (out, problem string) {
	const instead = "; compare connection.id with the connection's id instead"
	if reads, err := whenMayReadLabel(when); err != nil {
		return "", "the condition doesn't parse"
	} else if !reads {
		return when, ""
	}
	env, err := celEnv(false)
	if err != nil {
		return "", "the condition can't be read"
	}
	a, iss := env.Parse(when)
	if iss != nil && iss.Err() != nil {
		return "", "the condition doesn't parse"
	}
	native := a.NativeRep()
	text := []rune(when) // CEL counts characters
	type edit struct {
		at       int
		old, new string
	}
	edits := map[int]edit{}
	replace := func(id int64, old, new string) bool {
		r, ok := native.SourceInfo().GetOffsetRange(id)
		if !ok || int(r.Start) < 0 || !strings.HasPrefix(string(text[min(int(r.Start), len(text)):]), old) {
			return false
		}
		edits[int(r.Start)] = edit{int(r.Start), old, new}
		return true
	}
	isLabel := func(e ast.Expr) bool {
		return e.Kind() == ast.SelectKind && !e.AsSelect().IsTestOnly() && e.AsSelect().FieldName() == "label" &&
			e.AsSelect().Operand().Kind() == ast.IdentKind && e.AsSelect().Operand().AsIdent() == "connection"
	}
	converted := map[int64]bool{} // ids of the `connection` identifiers in a comparison that was converted
	compare := func(label ast.Expr, names ...ast.Expr) {
		if !isLabel(label) || problem != "" {
			return
		}
		for _, n := range names {
			var name string
			if n.Kind() == ast.LiteralKind {
				if s, ok := n.AsLiteral().(types.String); ok {
					name = string(s)
				}
			}
			if name == "" {
				return
			}
			id := connectionCalled(name, cons)
			if id == "" {
				problem = "the condition compares connection.label with something that isn't the present name of one connection" + instead
				return
			}
			if !replace(n.ID(), `"`+name+`"`, `"`+id+`"`) && !replace(n.ID(), `'`+name+`'`, `'`+id+`'`) {
				return
			}
		}
		if ident := label.AsSelect().Operand(); replace(ident.ID(), "connection.label", "connection.id") {
			converted[ident.ID()] = true
		}
	}
	var idents []int64
	shadowed := false
	ast.PreOrderVisit(native.Expr(), ast.NewExprVisitor(func(e ast.Expr) {
		switch e.Kind() {
		case ast.CallKind:
			c := e.AsCall()
			if len(c.Args()) != 2 {
				return
			}
			l, r := c.Args()[0], c.Args()[1]
			switch c.FunctionName() {
			case operators.Equals, operators.NotEquals:
				compare(l, r)
				compare(r, l)
			case operators.In:
				if r.Kind() == ast.ListKind {
					compare(l, r.AsList().Elements()...)
				}
			}
		case ast.SelectKind:
			s := e.AsSelect()
			if s.Operand().Kind() == ast.IdentKind && s.Operand().AsIdent() == "connection" && s.FieldName() != "label" {
				converted[s.Operand().ID()] = true // it keeps its meaning
			}
		case ast.IdentKind:
			if e.AsIdent() == "connection" {
				idents = append(idents, e.ID())
			}
		case ast.ComprehensionKind:
			c := e.AsComprehension()
			shadowed = shadowed || c.IterVar() == "connection" || c.IterVar2() == "connection" || c.AccuVar() == "connection"
		}
	}))
	if problem != "" {
		return "", problem
	}
	if shadowed || slices.ContainsFunc(idents, func(id int64) bool { return !converted[id] }) {
		return "", "the condition reads connection.label in a way that can't be converted" + instead
	}
	list := make([]edit, 0, len(edits))
	for _, e := range edits {
		list = append(list, e)
	}
	slices.SortFunc(list, func(a, b edit) int { return cmp.Compare(a.at, b.at) })
	var b strings.Builder
	done := 0
	for _, e := range list {
		b.WriteString(string(text[done:e.at]))
		b.WriteString(e.new)
		done = e.at + len([]rune(e.old))
	}
	b.WriteString(string(text[done:]))
	out = b.String()
	if reads, err := whenMayReadLabel(out); err != nil || reads {
		return "", "the condition reads connection.label in a way that can't be converted" + instead
	}
	return out, ""
}

// connectionCalled is the id of the one connection whose present name is label, removed ones included; "" when there is
// none or more than one.
func connectionCalled(label string, cons []ConnectionName) string {
	var id core.ConnectionID
	for _, c := range cons {
		if c.Label != label {
			continue
		}
		if id != "" {
			return ""
		}
		id = c.ID
	}
	return string(id)
}
