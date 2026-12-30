package openapi

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Operation is one operation of the document with the extensions its clients and the gateway read.
type Operation struct {
	ID     string   // operationId
	Method string   // upper case
	Route  string   // as the document writes it
	CLI    string   // x-kelso-cli: the command that calls it ("kelso team list"), or why none does
	Scopes []string // x-kelso-scopes: a token needs one of them; empty when the handler checks the caller
	// HasScopes is whether the operation has x-kelso-scopes at all: an empty list says the handler checks the
	// caller, where a missing one says nothing (an operation open without signing in).
	HasScopes bool
	// NotBuilt (x-kelso-not-built) is an operation that is contract only: no server code is generated for it, and the
	// gateway answers it with not_implemented.
	NotBuilt bool
	// Workspace is x-kelso-workspace; empty when the operation has none, which the gateway refuses to start with.
	Workspace WorkspaceClass
}

// WorkspaceClass says where a route's workspace comes from (29 How a request names its workspace).
type WorkspaceClass string

// The workspace classes.
const (
	// WorkspaceHome is a route that acts on the gateway's configured workspace whoever calls it, so a caller of
	// another workspace must never reach it.
	WorkspaceHome WorkspaceClass = "home"
	// WorkspaceAny is a route that acts on its caller's workspace, or on none.
	WorkspaceAny WorkspaceClass = "any"
	// WorkspaceCredential is a route without a signed-in caller, whose request carries a credential that belongs to
	// one workspace (a code, a token, an invite, a state, a broker's certificate).
	WorkspaceCredential WorkspaceClass = "credential"
)

// Valid reports whether c is one of the classes; the empty class is not.
func (c WorkspaceClass) Valid() bool {
	return c == WorkspaceHome || c == WorkspaceAny || c == WorkspaceCredential
}

// methods are the keys of a path item that hold an operation (OpenAPI 3.1).
var methods = map[string]bool{"get": true, "put": true, "post": true, "delete": true, "options": true, "head": true,
	"patch": true, "trace": true}

// pathItemFields are the other keys a path item may have; an x- extension is one too.
var pathItemFields = map[string]bool{"summary": true, "description": true, "servers": true, "parameters": true}

// Operations returns every operation of spec, in the document's order. It skips none: a document without paths, a
// path item or an operation that isn't a mapping (after its alias), a path item given as a $ref or with a key it
// doesn't know, and an operation without an operationId are refused, so a reader of the result (the gateway's scope
// checks) never misses an operation. An x-kelso-scopes that is not a list of distinct non-empty scope names is
// refused, and so is an x-kelso-workspace that isn't a class.
func Operations(spec []byte) ([]Operation, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(spec, &doc); err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	if len(doc.Content) != 1 {
		return nil, errors.New("openapi: not one document")
	}
	paths := deref(get(deref(doc.Content[0]), "paths"))
	if paths == nil || paths.Kind != yaml.MappingNode || len(paths.Content) == 0 {
		return nil, errors.New("openapi: no paths")
	}
	var out []Operation
	for i := 0; i+1 < len(paths.Content); i += 2 {
		route, ops := paths.Content[i].Value, deref(paths.Content[i+1])
		if ops.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("openapi: %s: the path item is not a mapping", route)
		}
		for j := 0; j+1 < len(ops.Content); j += 2 {
			var op struct {
				ID       string    `yaml:"operationId"`
				CLI      string    `yaml:"x-kelso-cli"`
				Scopes   yaml.Node `yaml:"x-kelso-scopes"`
				Wsp      yaml.Node `yaml:"x-kelso-workspace"`
				NotBuilt bool      `yaml:"x-kelso-not-built"`
			}
			field, node := ops.Content[j].Value, deref(ops.Content[j+1])
			switch {
			case methods[field]:
			case pathItemFields[field] || strings.HasPrefix(field, "x-"):
				continue
			default:
				return nil, fmt.Errorf("openapi: %s: the path item's %q is not supported", route, field)
			}
			key := strings.ToUpper(field) + " " + route
			if node.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("openapi: %s: the operation is not a mapping", key)
			}
			if err := node.Decode(&op); err != nil {
				return nil, fmt.Errorf("openapi: %s: %w", key, err)
			}
			if op.ID == "" {
				return nil, fmt.Errorf("openapi: %s: no operationId", key)
			}
			op.Scopes = derefValue(op.Scopes)
			o := Operation{ID: op.ID, Method: strings.ToUpper(field), Route: route, CLI: op.CLI, NotBuilt: op.NotBuilt}
			if o.HasScopes = !op.Scopes.IsZero(); o.HasScopes {
				if op.Scopes.Kind != yaml.SequenceNode {
					return nil, fmt.Errorf("openapi: %s: x-kelso-scopes is not a list", key)
				}
				if err := op.Scopes.Decode(&o.Scopes); err != nil {
					return nil, fmt.Errorf("openapi: %s: x-kelso-scopes: %w", key, err)
				}
				for k, s := range o.Scopes {
					if s == "" || strings.ContainsAny(s, " \t\n") || slices.Contains(o.Scopes[:k], s) {
						return nil, fmt.Errorf("openapi: %s: x-kelso-scopes: bad or repeated scope %q", key, s)
					}
				}
			}
			if wsp := derefValue(op.Wsp); !wsp.IsZero() {
				if o.Workspace = WorkspaceClass(wsp.Value); wsp.Kind != yaml.ScalarNode || !o.Workspace.Valid() {
					return nil, fmt.Errorf("openapi: %s: x-kelso-workspace is not home, any or credential", key)
				}
			}
			out = append(out, o)
		}
	}
	return out, nil
}

// deref is n, or what it aliases.
func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// derefValue is deref for a node held by value (a zero node stays zero).
func derefValue(n yaml.Node) yaml.Node {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return *deref(&n)
	}
	return n
}
