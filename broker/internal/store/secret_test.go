package store_test

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
)

// The store hands a typed credential out for the servers it was entered for and for no other: another host, another port,
// another scheme, or any server when none is recorded. A sign-in's tokens have no such list.
func TestSecretFor(t *testing.T) {
	const a, b = "https://a.example.org", "https://b.example.org:8443"
	plain := []byte("not-a-secret")
	for _, kind := range []string{store.KindToken, store.KindApp} {
		c := store.Credential{Slot: "default", Kind: kind, Secret: store.NewSecret(plain), Servers: []string{a, b}}
		for _, server := range c.Servers {
			if got, err := c.SecretFor(server); err != nil || string(got) != string(plain) {
				t.Errorf("%s for %s: %v", kind, server, err)
			}
		}
		for _, server := range []string{"https://c.example.org", a + ":8443", "https://b.example.org", "http://a.example.org", ""} {
			var moved *store.Moved
			if got, err := c.SecretFor(server); got != nil || !errors.As(err, &moved) {
				t.Errorf("%s was handed out for %q (%v)", kind, server, err)
			}
		}
		c.Servers = nil
		if got, err := c.SecretFor(a); got != nil || err == nil {
			t.Errorf("%s without recorded servers was handed out", kind)
		}
	}
	c := store.Credential{Slot: "default", Kind: store.KindOAuth2, Secret: store.NewSecret(plain)}
	if _, err := c.SecretFor(a); err != nil {
		t.Errorf("a sign-in: %v", err)
	}
	if s := fmt.Sprintf("%v %+v %#v", c.Secret, c, c.Secret); strings.Contains(s, string(plain)) || strings.Contains(s, fmt.Sprintf("%d", plain)) {
		t.Errorf("printed: %s", s)
	}
}

// Every function of the broker that reads a stored credential's plaintext. A new way of sending one shows up here: it
// has to get the plaintext by SecretFor, for the server its own request names, and never by SecretUnsent.
func TestWhoReadsSecrets(t *testing.T) {
	want := map[string][]string{
		"SecretFor": {
			"internal/mail.openIMAPWith",
			"internal/mail.openSMTP",
			"internal/oauth.AccessToken",
			"internal/oauth.postToken",
			"internal/outbound.send",
		},
		"AccessToken": {"internal/outbound.attach"},
		"SecretUnsent": {
			"cmd/kelso-broker.shareApp",     // stores the app for a second connection, whose servers it just compared
			"internal/mail.acquire",         // removed from an answer
			"internal/mail.submitStream",    // removed from an answer
			"internal/oauth.OwnClient",      // says whose client a sign-in has
			"internal/oauth.Refresh",        // reads the refresh token, which goes to the token endpoint in the fence
			"internal/oauth.expiring",       // looks for a refresh token
			"internal/outbound.slotSecrets", // removed from an answer
		},
	}
	got := map[string][]string{}
	fset := token.NewFileSet()
	const root = "../.."
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		pkg, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			name := "a declaration"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				name = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool { // any mention counts, so a method value does too
				s, ok := n.(*ast.SelectorExpr)
				if !ok || want[s.Sel.Name] == nil {
					return true
				}
				if x, ok := s.X.(*ast.Ident); s.Sel.Name != "AccessToken" || ok && x.Name == "oauth" { // not a field of that name
					got[s.Sel.Name] = append(got[s.Sel.Name], filepath.ToSlash(pkg)+"."+name)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, read := range slices.Sorted(maps.Keys(want)) {
		slices.Sort(got[read])
		if callers := slices.Compact(got[read]); !slices.Equal(callers, want[read]) {
			t.Errorf("%s is called by\n%s\nwant\n%s", read, strings.Join(callers, "\n"), strings.Join(want[read], "\n"))
		}
	}
}
