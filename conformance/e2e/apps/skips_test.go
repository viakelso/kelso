package apps

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// skipGates are the conditions a test of conformance/e2e may skip under, as source text of the if statement's
// init and condition: the environment gates the make targets set or leave unset. Any other skip goes through the
// defect registry (skipDefect), so the milestone gate (TestOpenDefects) sees it.
var skipGates = map[string]string{
	"testing.Short()":                            "go test -short leaves out what builds and runs the binaries",
	`os.Getenv(latencyEnv) != "1"`:               "make e2e-latency and make milestone-gate set it",
	`os.Getenv(gateEnv) != "1"`:                  "make e2e-latency and make milestone-gate set it",
	`os.Getenv("KELSO_MCP_CONFORMANCE") != "1"`:  "make mcp-conformance sets it",
	`os.Getenv(envDocker) != "1"`:                "the compose install with Docker is opt-in",
	`os.Getenv(envMailDovecot) != "1"`:           "the mail writes against Dovecot in Docker are opt-in (KELSO_TEST_DOVECOT; CI sets it)",
	`_, err := exec.LookPath(shell); err != nil`: "the installer is piped to each shell the host has",
	"os.Getuid() == 0":                           "root looks into every folder, so none can be out of its sight",
}

// returnGates are the conditions under which a test may return before its first assertion (an early return
// passes a test that checked nothing, which is a skip the gate can't see).
var returnGates = map[string]string{
	"len(knownDefects) == 0": "TestOpenDefects: nothing listed is the gate passing",
}

// skipFuncs are the functions whose skips are the registry's own.
var skipFuncs = map[string]bool{"skipDefect": true}

// assertions are the testing.T methods that make a test check something.
var assertions = map[string]bool{"Error": true, "Errorf": true, "Fatal": true, "Fatalf": true, "Fail": true,
	"FailNow": true}

// Every Skip, Skipf and SkipNow in conformance/e2e, called or taken as a method value, is either the registry's
// (skipDefect) or a call directly under one of skipGates; and no test (or subtest) returns before its first
// assertion but under one of returnGates. A plain skip or an early return would take a milestone test out of the
// gate without the registry listing it.
func TestSkipsGoThroughTheRegistry(t *testing.T) {
	fset := token.NewFileSet()
	skips, returns := 0, 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		// The Skip selectors of the calls directly under a gate.
		gated := map[token.Pos]bool{}
		ast.Inspect(f, func(x ast.Node) bool {
			is, ok := x.(*ast.IfStmt)
			if !ok {
				return true
			}
			if _, ok := skipGates[ifCond(t, fset, is)]; !ok {
				return true
			}
			for _, s := range is.Body.List {
				if es, ok := s.(*ast.ExprStmt); ok {
					if c, ok := es.X.(*ast.CallExpr); ok && isSkip(c.Fun) {
						gated[c.Fun.Pos()] = true
					}
				}
			}
			return true
		})
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && skipFuncs[fd.Name.Name] {
				continue
			}
			ast.Inspect(decl, func(x ast.Node) bool {
				if e, ok := x.(ast.Expr); ok && isSkip(e) {
					skips++
					if !gated[e.Pos()] {
						t.Errorf("%s: a skip outside the defect registry (a call or a method value): use skipDefect "+
							"with a knownDefects entry, or a call directly under an environment gate of skipGates",
							fset.Position(e.Pos()))
					}
				}
				return true
			})
		}
		// Tests and subtests: an if that returns before the first assertion.
		ast.Inspect(f, func(x ast.Node) bool {
			var body *ast.BlockStmt
			switch n := x.(type) {
			case *ast.FuncDecl:
				if strings.HasPrefix(n.Name.Name, "Test") && n.Body != nil {
					body = n.Body
				}
			case *ast.CallExpr:
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Run" && len(n.Args) == 2 {
					if fl, ok := n.Args[1].(*ast.FuncLit); ok {
						body = fl.Body
					}
				}
			}
			if body == nil {
				return true
			}
			for _, s := range body.List {
				if asserts(s) {
					break
				}
				is, ok := s.(*ast.IfStmt)
				if !ok || !returnsEarly(is.Body) {
					continue
				}
				returns++
				if _, ok := returnGates[ifCond(t, fset, is)]; !ok {
					t.Errorf("%s: a test returns before its first assertion: skip through skipDefect, or add the "+
						"condition to returnGates with the reason", fset.Position(is.Pos()))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if skips == 0 || returns == 0 {
		t.Fatalf("%d skips and %d early returns found: the walk is broken", skips, returns)
	}
}

// isSkip reports whether e is a selector of a method Skip, Skipf or SkipNow (called or not).
func isSkip(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	return ok && (sel.Sel.Name == "Skip" || sel.Sel.Name == "Skipf" || sel.Sel.Name == "SkipNow")
}

// asserts reports whether s calls an assertion method of a testing.T (anywhere inside it).
func asserts(s ast.Stmt) bool {
	found := false
	ast.Inspect(s, func(x ast.Node) bool {
		if c, ok := x.(*ast.CallExpr); ok {
			if sel, ok := c.Fun.(*ast.SelectorExpr); ok && assertions[sel.Sel.Name] {
				found = true
			}
		}
		return !found
	})
	return found
}

// returnsEarly reports whether a block ends in a return without asserting first.
func returnsEarly(b *ast.BlockStmt) bool {
	if len(b.List) == 0 {
		return false
	}
	if _, ok := b.List[len(b.List)-1].(*ast.ReturnStmt); !ok {
		return false
	}
	for _, s := range b.List {
		if asserts(s) {
			return false
		}
	}
	return true
}

// ifCond is an if statement's init and condition as source text.
func ifCond(t *testing.T, fset *token.FileSet, is *ast.IfStmt) string {
	cond := render(t, fset, is.Cond)
	if is.Init != nil {
		cond = render(t, fset, is.Init) + "; " + cond
	}
	return cond
}

func render(t *testing.T, fset *token.FileSet, n ast.Node) string {
	t.Helper()
	var b bytes.Buffer
	if err := printer.Fprint(&b, fset, n); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
