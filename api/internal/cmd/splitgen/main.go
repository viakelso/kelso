// Command splitgen cuts a generated Go file into a fixed number of files, so that none comes near the size a tracked file may have
// (scripts/nobinaries.mjs): x.gen.go, x_2.gen.go and so on. The name of a declaration alone decides its file, and each file keeps
// the generator's order. So two branches that change the API and are merged by text have what the generator makes of both; a cut that
// looks at sizes or neighbours moves with every change before it. Run by `make generate`. Usage: splitgen <go file>.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"hash/fnv"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	// fileCount can be raised, which moves most declarations to another file, once.
	fileCount = 8
	maxSize   = 1_500_000
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: splitgen <go file>")
		os.Exit(2)
	}
	if err := run(os.Args[1], fileCount, maxSize); err != nil {
		fmt.Fprintln(os.Stderr, "splitgen:", err)
		os.Exit(1)
	}
}

func run(file string, count, limit int) error {
	src, err := os.ReadFile(file) //nolint:gosec // G304: the generated file that make generate names
	if err != nil {
		return err
	}
	parts, err := split(src, count)
	if err != nil {
		return err
	}
	for i, p := range parts {
		if len(p) > limit {
			return fmt.Errorf("file %d of %s has %d bytes, more than %d: raise fileCount in api/internal/cmd/splitgen/main.go", i+1, file, len(p), limit)
		}
	}
	base, ok := strings.CutSuffix(file, ".gen.go")
	if !ok {
		return errors.New(file + " is no .gen.go file")
	}
	// Those of an earlier run first: fileCount may be lower now.
	old, err := filepath.Glob(base + "_*.gen.go")
	if err != nil {
		return err
	}
	further := regexp.MustCompile(`^_[0-9]+\.gen\.go$`)
	for _, f := range old {
		if further.MatchString(strings.TrimPrefix(f, base)) {
			if err := os.Remove(f); err != nil { //nolint:gosec // G703: a further file of the one make generate names
				return err
			}
		}
	}
	for i, p := range parts {
		name := file
		if i > 0 {
			name = base + "_" + strconv.Itoa(i+1) + ".gen.go"
		}
		if err := os.WriteFile(name, p, 0o644); err != nil { //nolint:gosec // G306: source code
			return err
		}
	}
	return nil
}

// split returns the count files that src becomes, each with the imports it uses and the build constraint. The package comment stays in the first one.
func split(src []byte, count int) ([][]byte, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", src, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	offset := func(p token.Pos) int { return fset.Position(p).Offset }
	head := string(src[:offset(f.Name.End())])
	mark := regexp.MustCompile(`(?m)^// Code generated .* DO NOT EDIT\.$`).FindString(head)
	if mark == "" {
		return nil, errors.New("the file isn't marked as generated")
	}
	if build := regexp.MustCompile(`(?m)^//go:build .*$`).FindString(head); build != "" {
		mark = build + "\n\n" + mark
	}

	type part struct {
		body []byte
		used map[string]bool
	}
	parts := make([]part, count)
	for i := range parts {
		parts[i].used = map[string]bool{}
	}
	at := offset(f.Name.End())
	for i, d := range f.Decls {
		end := offset(d.End())
		if i == len(f.Decls)-1 {
			end = len(src)
		}
		text := src[at:end] // with the comments before it
		at = end
		if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.IMPORT {
			continue
		}
		h := fnv.New32a()
		_, _ = h.Write([]byte(nameOf(d)))
		p := &parts[h.Sum32()%uint32(count)] //nolint:gosec // G115: a small constant
		p.body = append(p.body, text...)
		ast.Inspect(d, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok {
					p.used[x.Name] = true
				}
			}
			return true
		})
	}

	out := make([][]byte, count)
	for i, p := range parts {
		var b bytes.Buffer
		b.WriteString(head + "\n\n")
		imports, err := importsOf(f, p.used)
		if err != nil {
			return nil, err
		}
		b.WriteString(imports)
		b.Write(p.body)
		if out[i], err = format.Source(b.Bytes()); err != nil {
			return nil, err
		}
		head = mark + "\n\npackage " + f.Name.Name
	}
	return out, nil
}

// nameOf is what a declaration is known by: a method with its receiver, constants by their type, whose values may change.
func nameOf(d ast.Decl) string {
	switch d := d.(type) {
	case *ast.FuncDecl:
		if d.Recv != nil && len(d.Recv.List) == 1 {
			return types.ExprString(d.Recv.List[0].Type) + "." + d.Name.Name
		}
		return d.Name.Name
	case *ast.GenDecl:
		switch s := d.Specs[0].(type) {
		case *ast.TypeSpec:
			return s.Name.Name
		case *ast.ValueSpec:
			if s.Type != nil {
				return types.ExprString(s.Type)
			}
			return s.Names[0].Name
		}
	}
	return ""
}

// importsOf is the import declaration of a file that uses these names, the standard library first as in the source.
func importsOf(f *ast.File, used map[string]bool) (string, error) {
	var std, other string
	for _, s := range f.Imports {
		p, err := strconv.Unquote(s.Path.Value)
		if err != nil {
			return "", err
		}
		name, line := path.Base(p), s.Path.Value+"\n"
		if s.Name != nil {
			name, line = s.Name.Name, s.Name.Name+" "+line
		}
		switch {
		case !used[name]:
		case strings.Contains(p, "."):
			other += line
		default:
			std += line
		}
	}
	if std+other == "" {
		return "", nil
	}
	return "import (\n" + std + "\n" + other + ")\n\n", nil
}
