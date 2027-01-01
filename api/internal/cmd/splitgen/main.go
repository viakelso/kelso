// Command splitgen cuts a generated Go file into several, so that none comes near the size a tracked file may have
// (scripts/nobinaries.mjs): x.gen.go keeps the beginning, x_2.gen.go, x_3.gen.go and so on hold the rest, in the same order. It cuts
// by size, between declarations, so a file is added as the code grows. Run by `make generate`. Usage: splitgen <go file>.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// maxSize is what a file may have; one declaration alone can be larger.
const maxSize = 768 << 10

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: splitgen <go file>")
		os.Exit(2)
	}
	if err := run(os.Args[1], maxSize); err != nil {
		fmt.Fprintln(os.Stderr, "splitgen:", err)
		os.Exit(1)
	}
}

func run(file string, limit int) error {
	src, err := os.ReadFile(file) //nolint:gosec // G304: the generated file that make generate names
	if err != nil {
		return err
	}
	parts, err := split(src, limit)
	if err != nil {
		return err
	}
	base, ok := strings.CutSuffix(file, ".gen.go")
	if !ok {
		return errors.New(file + " is no .gen.go file")
	}
	// Those of an earlier run first: there may be fewer now.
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

// split returns the files that src becomes, each with the imports it uses. The package comment stays in the first one.
func split(src []byte, limit int) ([][]byte, error) {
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
	imports := map[string]string{} // the line of each import, by the name it is used with
	var names []string
	for _, s := range f.Imports {
		p, err := strconv.Unquote(s.Path.Value)
		if err != nil {
			return nil, err
		}
		name := path.Base(p)
		if s.Name != nil {
			name = s.Name.Name
		}
		names = append(names, name)
		imports[name] = string(src[offset(s.Pos()):offset(s.End())])
	}

	var out [][]byte
	var body []byte
	used := map[string]bool{}
	flush := func() error {
		var b bytes.Buffer
		b.WriteString(head + "\n\nimport (\n")
		// The standard library first, as in src.
		for _, std := range []bool{true, false} {
			for _, n := range names {
				if used[n] && std == !strings.Contains(imports[n], ".") {
					b.WriteString(imports[n] + "\n")
				}
			}
			b.WriteString("\n")
		}
		b.WriteString(")\n\n")
		b.Write(body)
		done, err := format.Source(b.Bytes())
		if err != nil {
			return err
		}
		out, body, used = append(out, done), nil, map[string]bool{}
		head = mark + "\n\npackage " + f.Name.Name
		return nil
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
		if len(body) > 0 && len(body)+len(text) > limit {
			if err := flush(); err != nil {
				return nil, err
			}
		}
		body = append(body, text...)
		ast.Inspect(d, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok {
					used[x.Name] = true
				}
			}
			return true
		})
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}
