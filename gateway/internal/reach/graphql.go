package reach

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// GraphQL classifies a raw GraphQL request (09 Tier 3, 31 Classify). The document is parsed without a schema:
// parse errors, a document of several operations without operation_name and subscriptions are refused. Root
// fields are resolved through fragments; @skip and @include fields count as present. A query the manifest pins
// is a read and goes out exactly as written; any other document is classified by the patterns or by its type (a
// query is a read unless it selects a sensitive field at any depth, a mutation a write), and goes out re-serialised,
// never as the caller's bytes. A read goes with a read grant when the broker's own check agrees
// (manifest.QueryOnly); otherwise the grant is a write's.
func GraphQL(m *manifest.Manifest, owner []manifest.Pattern, req GraphQLRequest) (Call, error) {
	gq := m.GraphQL
	if gq == nil {
		return Call{}, invalid("the connector has no GraphQL endpoint")
	}
	doc, err := parser.ParseQuery(&ast.Source{Input: req.Query})
	if err != nil {
		return Call{}, invalid("the document doesn't parse")
	}
	op, err := operation(doc, req.OperationName)
	if err != nil {
		return Call{}, err
	}
	typ := string(op.Operation)
	if typ != manifest.GraphQLQuery && typ != manifest.GraphQLMutation {
		return Call{}, invalid("%s operations are refused", typ)
	}
	roots, err := rootFields(doc, op.SelectionSet)
	if err != nil {
		return Call{}, err
	}
	ref := &core.GraphQLRef{Type: typ, Roots: roots, OperationName: op.Name}
	call := Call{Tier: core.TierGraphQL, GraphQL: ref, Method: http.MethodPost, Path: gq.Path,
		Header: http.Header{"Content-Type": {"application/json"}}, GrantOp: OpGraphQL, GrantKind: manifest.KindWrite}

	// A pinned query: sent as written, because the broker checks the hash of the text it receives.
	if typ == manifest.GraphQLQuery {
		body, err := graphQLBody(req.Query, req.OperationName, req.Variables)
		if err != nil {
			return Call{}, err
		}
		if pin, ok := m.PinnedQuery("application/json", "", "", body); ok {
			c := manifest.Class{Kind: manifest.KindRead, Risk: 1, Known: true, By: manifest.ByOp, Ops: []string{pin.ID}}
			call.Op, call.Body, call.GrantKind = opRef(m, c), body, manifest.KindRead
			return call, nil
		}
	}

	def := manifest.Class{Kind: manifest.KindRead, By: manifest.ByDefault}
	if typ == manifest.GraphQLMutation || selectsAny(doc, op.SelectionSet, gq.SensitiveRoots) {
		def.Kind = manifest.KindWrite
	}
	c := def
	match := func(p manifest.Pattern) bool { return p.MatchGraphQL(typ, roots) }
	if i := slices.IndexFunc(m.Patterns, match); i >= 0 && (def.Kind != manifest.KindWrite || m.Patterns[i].As.Kind != manifest.KindRead) {
		c = manifest.PatternClassOf(m.Patterns[i])
	} else if p, ok := ownerPattern(owner, def.Kind, match); ok {
		c = manifest.PatternClassOf(p)
	}
	var sb strings.Builder
	formatter.NewFormatter(&sb, formatter.WithIndent("  ")).FormatQueryDocument(doc)
	body, err := graphQLBody(sb.String(), req.OperationName, req.Variables)
	if err != nil {
		return Call{}, err
	}
	call.Op, call.Body = opRef(m, c), body
	// A read the broker can tell is one (manifest.QueryOnly: queries and fragments only, no sensitive name) goes
	// with a read grant, so it runs under a read-only raw ceiling; any other document is a write at the broker
	// whatever its class here.
	if c.Kind == manifest.KindRead && m.QueryOnly("application/json", "", "", body) {
		call.GrantKind = manifest.KindRead
	}
	return call, nil
}

// selectsAny reports whether the selection set selects a field named in names at any depth, through inline
// fragments and fragment spreads: a sensitive field (GitLab's ciVariables, Linear's webhooks) is as sensitive
// under project { } or team { } as at the root. The field's name counts, not its alias.
func selectsAny(doc *ast.QueryDocument, set ast.SelectionSet, names []string) bool {
	if len(names) == 0 {
		return false
	}
	seen := map[string]bool{}
	var walk func(ast.SelectionSet) bool
	walk = func(set ast.SelectionSet) bool {
		for _, s := range set {
			switch s := s.(type) {
			case *ast.Field:
				if slices.Contains(names, s.Name) || walk(s.SelectionSet) {
					return true
				}
			case *ast.InlineFragment:
				if walk(s.SelectionSet) {
					return true
				}
			case *ast.FragmentSpread:
				if seen[s.Name] {
					continue
				}
				seen[s.Name] = true
				if f := doc.Fragments.ForName(s.Name); f != nil && walk(f.SelectionSet) {
					return true
				}
			}
		}
		return false
	}
	return walk(set)
}

// operation picks the operation a request runs: the only one, or the one operation_name names. Operation names
// must be unique (the spec's rule, which a schema-less parse doesn't check): a server might run another operation
// of the same name than the one classified.
func operation(doc *ast.QueryDocument, name string) (*ast.OperationDefinition, error) {
	names := map[string]bool{}
	for _, op := range doc.Operations {
		if op.Name == "" {
			continue
		}
		if names[op.Name] {
			return nil, invalid("operation %q is defined twice", op.Name)
		}
		names[op.Name] = true
	}
	if name == "" {
		if len(doc.Operations) != 1 {
			return nil, invalid("a document of several operations needs operation_name")
		}
		return doc.Operations[0], nil
	}
	op := doc.Operations.ForName(name)
	if op == nil {
		return nil, invalid("no operation %q in the document", name)
	}
	return op, nil
}

// rootFields returns the root field names of a selection set, through fragment spreads and inline fragments,
// sorted and unique. Aliases don't hide a field: its name counts.
func rootFields(doc *ast.QueryDocument, set ast.SelectionSet) ([]string, error) {
	var roots []string
	seen := map[string]bool{} // fragments already expanded
	var walk func(ast.SelectionSet) error
	walk = func(set ast.SelectionSet) error {
		for _, s := range set {
			switch s := s.(type) {
			case *ast.Field:
				if !slices.Contains(roots, s.Name) {
					roots = append(roots, s.Name)
				}
			case *ast.InlineFragment:
				if err := walk(s.SelectionSet); err != nil {
					return err
				}
			case *ast.FragmentSpread:
				if seen[s.Name] {
					continue
				}
				seen[s.Name] = true
				f := doc.Fragments.ForName(s.Name)
				if f == nil {
					return invalid("fragment %q is not defined", s.Name)
				}
				if err := walk(f.SelectionSet); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(set); err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		return nil, invalid("the operation selects no field")
	}
	slices.Sort(roots)
	return roots, nil
}

// graphQLBody is the JSON body of a GraphQL request: query, and operationName and variables when given.
func graphQLBody(query, name string, vars map[string]any) ([]byte, error) {
	body := map[string]any{"query": query}
	if name != "" {
		body["operationName"] = name
	}
	if vars != nil {
		body["variables"] = vars
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, kelso.New(problem.InvalidInput, "variables")
	}
	return b, nil
}
