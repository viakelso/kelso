// Command workspace-rename is the scripted rewrite of "tenant" to "workspace" (docs/design/29, The name
// "workspace" everywhere; ADR-0041). It is kept so that branches opened before the rename can rebase with the same
// rewrite:
//
//	scripts/workspace-rename.sh [files...]
//
// The script builds this command and runs it on the files it lists. It rewrites in place:
//
//   - Go files, token by token (go/scanner): identifiers ("Tenant" → "Workspace", "tenant" → "workspace", and the
//     short form "ten"/"Ten" as a word of an identifier → "wsp"/"Wsp"); comments, string literals and struct tags
//     get the text rule below. A string literal that is exactly "tenant" is left for review by hand: it is the
//     audit entry member, which stays (the entry format is hashed into the log).
//   - Any other file by the text rule: "tenant" → "workspace" in every case form, and the id prefix "ten_" →
//     "wsp_".
//
// The short form "ten" alone is only an identifier rule: in text it is a number ("ten seconds") or a wire key (the
// CBOR key "ten" of signed broker structures, which change only with their version), neither of which changes here.
package main

import (
	"bytes"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"regexp"
	"strings"
)

var (
	upperShort = regexp.MustCompile(`(^|_|[a-z0-9])Ten($|[A-Z0-9_])`)
	lowerShort = regexp.MustCompile(`(^|_)ten($|[A-Z0-9_])`)
	word       = regexp.MustCompile(`(?i)tenant`)
	idPrefix   = regexp.MustCompile(`\bten_`)
)

// Ident renames a Go identifier.
func Ident(s string) string {
	s = strings.NewReplacer("Tenant", "Workspace", "tenant", "workspace", "TENANT", "WORKSPACE").Replace(s)
	for range 2 { // matches may share a separator
		s = upperShort.ReplaceAllString(s, "${1}Wsp${2}")
		s = lowerShort.ReplaceAllString(s, "${1}wsp${2}")
	}
	return s
}

// Text renames "tenant" in prose, SQL, YAML and other text, keeping the case form, and the id prefix "ten_".
func Text(s string) string { return idPrefix.ReplaceAllString(text(s), "wsp_") }

func text(s string) string {
	return word.ReplaceAllStringFunc(s, func(m string) string {
		switch {
		case m == "TENANT":
			return "WORKSPACE"
		case m[0] == 'T':
			return "Workspace"
		default:
			return "workspace"
		}
	})
}

func goFile(src []byte) ([]byte, error) {
	fset := token.NewFileSet()
	f := fset.AddFile("", fset.Base(), len(src))
	var s scanner.Scanner
	var errs scanner.ErrorList
	s.Init(f, src, func(pos token.Position, msg string) { errs.Add(pos, msg) }, scanner.ScanComments)
	var out bytes.Buffer
	last := 0
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		off := f.Offset(pos)
		var repl string
		switch tok {
		case token.IDENT:
			repl = Ident(lit)
		case token.COMMENT:
			repl = Text(lit)
		case token.STRING:
			switch {
			case lit == `"tenant"`:
				repl = lit
			default:
				repl = Text(lit)
			}
		default:
			continue
		}
		if repl == lit {
			continue
		}
		out.Write(src[last:off])
		out.WriteString(repl)
		last = off + len(lit)
	}
	if errs.Len() > 0 {
		return nil, errs.Err()
	}
	out.Write(src[last:])
	return out.Bytes(), nil
}

func main() {
	failed := false
	for _, path := range os.Args[1:] {
		src, err := os.ReadFile(path) //nolint:gosec // paths come from the maintainer's command line
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			failed = true
			continue
		}
		var out []byte
		if strings.HasSuffix(path, ".go") {
			if out, err = goFile(src); err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
				failed = true
				continue
			}
		} else {
			out = []byte(Text(string(src)))
		}
		if !bytes.Equal(out, src) {
			if err := os.WriteFile(path, out, 0o644); err != nil { //nolint:gosec // a source file, world-readable as checked out
				fmt.Fprintln(os.Stderr, err)
				failed = true
			}
		}
	}
	if failed {
		os.Exit(1)
	}
}
