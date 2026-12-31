// Package sqlguard is the analyzer that keeps SQL inside gateway/internal/store (17 Module boundaries; 11 Workspace
// isolation: "Queries is reachable only through WithWorkspace. A lint rule forbids other uses of the pool").
//
// It reports, in every package except the store itself and the test harness that sets up databases:
//   - an import of a SQL driver or database package (database/sql, pgx, lib/pq, sqlx, GORM, SQLite drivers);
//   - a use of any function, method, field or type of those packages without importing them, e.g. a method call on
//     a pgx pool reached through conformance/testkit's DB.Admin (testkit is the one exempt surface that hands out
//     pools; tests outside the store may use its DSNs and NewDB, not its pools);
//   - a use of store.New or (*store.Queries).WithTx, the two ways to obtain Queries without WithWorkspace;
//   - the same for the identity side (29 The identity schema): identitydb.New or (*identitydb.Queries).WithTx, the
//     ways to obtain identity queries without store.Identity.WithIdentity, and any import of identitydb outside the
//     packages 29 names as the identity code path (IdentityCallers).
//
// depguard (.golangci.yml) enforces the import half too; this analyzer is the second line and also covers the
// constructor. It runs over every package of the workspace in its own test (sqlguard_test.go), and as a vet tool:
//
//	go build -o sqlguard ./internal/store/sqlguard/cmd/sqlguard && go vet -vettool=$PWD/sqlguard ./...
package sqlguard

import (
	"go/ast"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// StorePath is the import path of the one package allowed to touch SQL.
const StorePath = "viakelso.com/kelso/gateway/internal/store"

// IdentityPath is the import path of the generated identity queries.
const IdentityPath = StorePath + "/identitydb"

// IdentityCallers are the packages, besides the store, that may use the identity queries (through WithIdentity): the
// authenticator, the confirmation passkey verifier, the token endpoints with their credential locators, the account
// routes, the team service and the records of managing apps and of broker pools, which belong to no workspace (29 The identity
// schema).
var IdentityCallers = []string{
	"viakelso.com/kelso/gateway/internal/authn",
	"viakelso.com/kelso/gateway/internal/confirm",
	"viakelso.com/kelso/gateway/internal/tokens",
	"viakelso.com/kelso/gateway/internal/httpapi",
	"viakelso.com/kelso/gateway/internal/team",
	"viakelso.com/kelso/gateway/internal/managed",
	"viakelso.com/kelso/gateway/internal/brokerpools",
}

// allowed lists package path prefixes exempt from the rule: the store (with its subpackages and tests) and the
// test harness that creates schemas and roles.
var allowed = []string{
	StorePath,
	"viakelso.com/kelso/conformance/testkit",
}

// forbidden lists import path prefixes that give direct database access.
var forbidden = []string{
	"database/sql",
	"github.com/jackc/pgx",
	"github.com/jackc/pgconn",
	"github.com/lib/pq",
	"github.com/jmoiron/sqlx",
	"gorm.io/",
	"github.com/mattn/go-sqlite3",
	"modernc.org/sqlite",
	"zombiezen.com/go/sqlite",
}

// Analyzer reports SQL access outside the store.
var Analyzer = &analysis.Analyzer{
	Name: "sqlguard",
	Doc:  "forbid SQL drivers and store.Queries construction outside gateway/internal/store",
	URL:  "https://viakelso.com/kelso/gateway/internal/store/sqlguard",
	Run:  run,
}

// Exempt reports whether the package with this import path may touch SQL. External test packages ("…_test") of an
// exempt package are exempt too.
func Exempt(pkgPath string) bool {
	p := strings.TrimSuffix(pkgPath, "_test")
	for _, a := range allowed {
		if p == a || strings.HasPrefix(p, a+"/") {
			return true
		}
	}
	return false
}

func forbiddenImport(path string) bool {
	for _, f := range forbidden {
		if path == f || strings.HasPrefix(path, strings.TrimSuffix(f, "/")+"/") {
			return true
		}
	}
	return false
}

func run(pass *analysis.Pass) (any, error) {
	if Exempt(pass.Pkg.Path()) {
		return nil, nil
	}
	for _, f := range pass.Files {
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if forbiddenImport(path) {
				pass.Reportf(imp.Pos(), "import of %s outside gateway/internal/store: only the store touches SQL", path)
			}
			if path == IdentityPath && !identityCaller(pass.Pkg.Path()) {
				pass.Reportf(imp.Pos(), "import of %s outside the identity code path: only %s use the identity side",
					path, strings.Join(shortNames(IdentityCallers), ", "))
			}
		}
	}
	for id, obj := range pass.TypesInfo.Uses {
		if obj.Pkg() == nil {
			continue
		}
		if path := obj.Pkg().Path(); forbiddenImport(path) {
			pass.Reportf(id.Pos(), "use of %s.%s outside gateway/internal/store: only the store touches SQL", path, obj.Name())
			continue
		}
		pkg := obj.Pkg().Path()
		if pkg != StorePath && pkg != IdentityPath {
			continue
		}
		fn, ok := obj.(*types.Func)
		if !ok {
			continue
		}
		name, via := "store", "store.WithWorkspace"
		if pkg == IdentityPath {
			name, via = "identitydb", "store.Identity.WithIdentity"
		}
		recv := fn.Signature().Recv()
		switch {
		case recv == nil && fn.Name() == "New":
			report(pass, id, name+".New", via)
		case recv != nil && fn.Name() == "WithTx" && isQueries(recv.Type()):
			report(pass, id, "(*"+name+".Queries).WithTx", via)
		}
	}
	return nil, nil
}

func report(pass *analysis.Pass, id *ast.Ident, what, via string) {
	pass.Reportf(id.Pos(), "%s outside gateway/internal/store: obtain Queries only through %s", what, via)
}

// identityCaller reports whether a package (or its external test package) may import the identity queries.
func identityCaller(pkgPath string) bool {
	p := strings.TrimSuffix(pkgPath, "_test")
	for _, c := range IdentityCallers {
		if p == c || strings.HasPrefix(p, c+"/") {
			return true
		}
	}
	return false
}

func shortNames(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = p[strings.LastIndex(p, "/")+1:]
	}
	return out
}

func isQueries(t types.Type) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	return ok && n.Obj().Name() == "Queries"
}
