package httpapi

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/openapi"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// The scopes the gateway enforces come from the document's x-kelso-scopes: each names a scope the token service
// issues, on an operation the server has, and a public operation takes none.
func TestScopesFromTheDocument(t *testing.T) {
	scopeOf, err := scopeOf()
	if err != nil {
		t.Fatal(err)
	}
	if len(scopeOf) == 0 {
		t.Fatal("no x-kelso-scopes read from the document")
	}
	handlers := reflect.TypeFor[gen.StrictServerInterface]()
	for op, scopes := range scopeOf {
		if _, ok := handlers.MethodByName(op); !ok {
			t.Errorf("%s: x-kelso-scopes on an operation the server doesn't have", op)
		}
		if forManagingApps(scopes) {
			if len(scopes) != 1 {
				t.Errorf("%s: %v: a management route takes no other scope", op, scopes)
			}
			continue
		}
		for _, s := range scopes {
			if !slices.Contains(tokens.AllScopes, s) {
				t.Errorf("%s: x-kelso-scopes names %q, which the token service doesn't issue", op, s)
			}
		}
		if _, public := authOf[op]; public {
			t.Errorf("%s: a public operation has x-kelso-scopes", op)
		}
	}
	for op := range proposeReadable {
		if len(scopeOf[op]) == 0 {
			t.Errorf("%s: readable with admin:propose, but it has no x-kelso-scopes", op)
		}
	}
	// A few the API description promises.
	for op, want := range map[string][]string{
		"ListUsers":             {core.ScopeAdminUsers},
		"EraseAuditEntry":       {core.ScopeAdminAudit},
		"DecideApproval":        {core.ScopeApprovalsDecide},
		"FollowWorkspacePolicy": {core.ScopeAdminConnections, core.ScopeAdminPersonalConnections},
		"PutPersonalPolicy":     {core.ScopeAdminConnections, core.ScopeAdminPersonalConnections},
	} {
		if !slices.Equal(scopeOf[op], want) {
			t.Errorf("%s: scopes %v, want %v", op, scopeOf[op], want)
		}
	}
}

// A malformed x-kelso-scopes is an error, and so is a missing one on an operation that needs a principal or one on
// an operation that doesn't: New refuses to start, so a forgotten list fails closed.
func TestScopesOfRefusesAMalformedDocument(t *testing.T) {
	op := func(id, ext string) string {
		return "paths:\n  /v1/x:\n    get:\n      operationId: " + id + "\n" + ext
	}
	for name, spec := range map[string]string{
		"not a list":            op("getMe", "      x-kelso-scopes: admin:users\n"),
		"repeated":              op("getMe", "      x-kelso-scopes: [ops:read, ops:read]\n"),
		"missing":               op("getMe", ""),
		"on a public operation": op("getDiscovery", "      x-kelso-scopes: []\n"),
	} {
		if _, err := scopesOf([]byte(spec)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	got, err := scopesOf([]byte(op("getMe", "      x-kelso-scopes: []\n")))
	if err != nil || len(got) != 0 {
		t.Fatalf("an empty list: %v %v", got, err)
	}
}

// The scope table the gateway enforces, golden (KELSO_UPDATE_GOLDEN=1 updates it): one line per operation that needs
// a principal, its handler and the scopes it takes ("-": none, the handler checks). Changing any operation's
// x-kelso-scopes, dropping one or adding one shows as a diff here, to be reviewed as the access change it is.
func TestScopeTableGolden(t *testing.T) {
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		t.Fatal(err)
	}
	enforced, err := scopeOf()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, o := range ops {
		if !o.HasScopes || o.NotBuilt {
			continue
		}
		op := handlerName(o.ID)
		scopes := "-"
		if len(o.Scopes) > 0 {
			scopes = strings.Join(o.Scopes, " ")
		}
		lines = append(lines, op+" "+scopes)
		if !slices.Equal(enforced[op], o.Scopes) && (len(o.Scopes) > 0 || enforced[op] != nil) {
			t.Errorf("%s: enforced %v, the document says %v", op, enforced[op], o.Scopes)
		}
	}
	slices.Sort(lines)
	got := []byte("# The scopes each operation that needs a principal takes (one of them; -: the handler checks).\n" +
		"# KELSO_UPDATE_GOLDEN=1 go test -run TestScopeTableGolden ./internal/httpapi rewrites it.\n" +
		strings.Join(lines, "\n") + "\n")
	path := filepath.Join("testdata", "scopes.golden")
	if os.Getenv("KELSO_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		gl, wl := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
		for _, l := range wl {
			if !slices.Contains(gl, l) {
				t.Errorf("- %s", l)
			}
		}
		for _, l := range gl {
			if !slices.Contains(wl, l) {
				t.Errorf("+ %s", l)
			}
		}
		t.Fatal("the scope table differs from testdata/scopes.golden (KELSO_UPDATE_GOLDEN=1 updates it)")
	}
}

// Every handler the server has is an operation of the document that Operations read, or a public one: an operation
// Operations skipped would have no scope check, so this fails rather than leave it open.
func TestEveryHandlerIsScoped(t *testing.T) {
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, o := range ops {
		read[handlerName(o.ID)] = true
	}
	handlers := reflect.TypeFor[gen.StrictServerInterface]()
	for i := range handlers.NumMethod() {
		name := handlers.Method(i).Name
		if _, public := authOf[name]; !public && !read[name] {
			t.Errorf("%s: a handler with neither x-kelso-scopes nor a place in authOf", name)
		}
	}
	for name := range authOf {
		if _, ok := handlers.MethodByName(name); !ok {
			t.Errorf("%s: in authOf, but the server has no such handler", name)
		}
	}
}
