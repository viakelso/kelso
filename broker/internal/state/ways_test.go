package state_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Every function of the broker that opens a stored credential, builds a request, dials or hands a batch on is a way out for
// what a connection gives access to (docs/design/40 Where it is decided). Each either asks whether whoever it is for may use the
// connection, by the call named here, or has a reason here why nobody has to be asked. A new one fails until it has a row.
func TestEveryWayOutIsDecided(t *testing.T) {
	decided := map[string]string{
		"internal/mail.Transport.credential":    "permits", // every verb and IDLE
		"internal/outbound.Outbound.Upgrade":    "permitSlot",
		"internal/outbound.Outbound.Upload":     "permitSlot",
		"internal/outbound.Outbound.credential": "usable",
		"internal/outbound.Outbound.do":         "usable", // again after a renewal
		"internal/outbound.download.request":    "permitSlot",
		"internal/pool.Pool.endToken":           "EndingCredential", // the ending mark and original slot fence
		"internal/streams.runner.emit":          "may",
	}
	undecided := map[string]string{
		"internal/outbound.Outbound.send":               "do and its redirects, with the credential that was decided",
		"internal/outbound.admittedTransport.RoundTrip": "the caller decided credential use; this transport only adds current server admission before sending",
		"internal/mail.Transport.dial":                  "with the password that credential decided, or a probe's",
		"internal/pool.SignInServer.DialContext":        "only a guarded TCP connection, no credential; its adapter must decide use before sending one",
		"cmd/kelso-broker.poolInputServer.DialContext":  "the pool's guarded dial, with a fixed refusal code instead of resolver text",
		"internal/watch.PollScheduler.emit":             "each request of the poll was decided just before",

		"internal/outbound.Outbound.probeSend": "a check says whose a credential is, to whoever manages the connection",
		"internal/state.State.check":           "the same",

		"internal/oauth.Manager.Prepare":           "renews, which gives nobody anything",
		"internal/oauth.Manager.Refresh":           "the same",
		"internal/oauth.Manager.postToken":         "the same, and the end of a sign-in, which was decided when it began",
		"internal/oauth.Manager.app":               "the app's secret, for these",
		"internal/oauth.Manager.getJSON":           "reads what an MCP server says of itself before a sign-in, without a credential",
		"internal/oauth.Manager.challengeMetadata": "the same",
		"internal/oauth.Manager.registerClient":    "registers kelso there, without a credential",

		"internal/outbound.Outbound.slotSecrets": "removes the secrets from an answer",
		"internal/state.State.slotConsents":      "reads consents",
		"internal/state.State.WithdrawConsent":   "reads consents",
		"internal/state.State.StagingResult":     "reads private account metadata for a bound staged session, never returns the secret",
		"internal/state.State.heldConsents":      "reads consents",
		"internal/state.State.slotCredential":    "opens it for PermitSlot, which decides, and for what the report says of it",
		"internal/ratekey.Keys.app":              "reads which app a credential was made with, to count its limit",
		"internal/store.Store.commit":            "compares what it stored",
		"internal/store.Store.MCPLineage":        "derives a sign-in identity without returning its secret; the executor and outbound decide use with PermitSlot",
		"cmd/kelso-broker.shareApp":              "copies an app's secret on the host, for the operator",
		"cmd/kelso-broker.app.wire":              "gives the mail transport its store",
		"cmd/kelso-broker.initStore":             "the same",

		"cmd/kelso-broker.dialControl":      "the broker's own socket",
		"cmd/kelso-broker.listenControl":    "the broker's own socket",
		"cmd/kelso-broker.e2eOptions":       "for the end-to-end tests",
		"cmd/kelso-broker.readE2EClock":     "for the end-to-end tests",
		"pkg/gatewaydial.Gateway.dialRaw":   "the gateway",
		"pkg/gatewaydial.Gateway.verify":    "the gateway",
		"cmd/kelso-broker.gatewayDialerFor": "only the TCP connection under pkg/gatewaydial, which checks that the gateway answers",
	}
	calls := map[string]map[string]bool{}
	fset := token.NewFileSet()
	// The broker reaches the gateway through pkg/gatewaydial, so its ways out are the broker's too.
	for _, root := range []struct{ dir, as string }{{"../..", ""}, {"../../../pkg/gatewaydial", "pkg/gatewaydial"}} {
		err := filepath.WalkDir(root.dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			pkg, err := filepath.Rel(root.dir, filepath.Dir(path))
			if err != nil {
				return err
			}
			if root.as != "" {
				pkg = filepath.Join(root.as, pkg)
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				name := fn.Name.Name
				if fn.Recv != nil {
					name = strings.TrimPrefix(types.ExprString(fn.Recv.List[0].Type), "*") + "." + name
				}
				mentions, out := map[string]bool{}, false
				ast.Inspect(fn, func(n ast.Node) bool {
					sel, ok := n.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					mentions[sel.Sel.Name] = true
					out = out || wayOut(filepath.ToSlash(pkg), sel)
					return true
				})
				if out {
					calls[filepath.ToSlash(pkg)+"."+name] = mentions
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, fn := range slices.Sorted(maps.Keys(calls)) {
		by, ok := decided[fn]
		switch {
		case ok && !calls[fn][by]:
			t.Errorf("%s doesn't ask: it no longer calls %s", fn, by)
		case !ok && undecided[fn] == "":
			t.Errorf("%s is a way out without a row", fn)
		}
	}
	for _, rows := range []map[string]string{decided, undecided} {
		for _, fn := range slices.Sorted(maps.Keys(rows)) {
			if calls[fn] == nil {
				t.Errorf("%s has a row and is no way out", fn)
			}
		}
	}
}

// wayOut reports whether a mention, as a call or as a function value, is one of a way out.
func wayOut(pkg string, sel *ast.SelectorExpr) bool {
	on := types.ExprString(sel.X)
	switch sel.Sel.Name {
	case "Credential": // the store's, not a field of that name
		return on == "s" || strings.HasSuffix(on, "st") || strings.HasSuffix(on, "Store()")
	case "Credentials": // the mail transport's
		return pkg == "internal/mail" && strings.HasSuffix(on, ".c")
	case "Prepare", "Refresh": // a renewal's result is the credential
		return on == "(*r)" || on == "om"
	case "NewRequest", "NewRequestWithContext":
		return on == "http"
	case "Emit", "DialContext":
		return true
	}
	return false
}
