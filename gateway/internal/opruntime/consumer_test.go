package opruntime_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"

	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

// Every grant of a call names who makes it and for what use: the call's own request, a read before it, a mail verb, a file step and an MCP
// tool. One that left it out would later be refused as somebody unknown. A broker that doesn't know the field refuses a grant
// that has it, so it gets none.
func TestEveryGrantOfACallNamesItsConsumer(t *testing.T) {
	was, wasReader := principal, reader
	t.Cleanup(func() { principal, reader = was, wasReader })
	const app = "app_01"
	kinds := map[string]func(t *testing.T, protocol uint32) ([]core.ExecRequest, ed25519.PublicKey){
		"an operation with a read": func(t *testing.T, protocol uint32) ([]core.ExecRequest, ed25519.PublicKey) {
			e := newEnv(t)
			e.router.Consumers = protocol
			_, _ = e.run(t, "github.issue.comment.create", `{"owner":"acme","name":"api","number":7,"body":"hi"}`)
			return append(e.repos.lookups, e.router.Requests...), e.gpub
		},
		"a mail write with a read": func(t *testing.T, protocol uint32) ([]core.ExecRequest, ed25519.PublicKey) {
			e := newMailEnv(t, mailc.Connector(), mailServer(250))
			e.router.Consumers = protocol
			_, _ = e.runApproved(t, "mail.message.trash", `{"id":"INBOX/9/4"}`)
			return e.router.Requests, e.gpub
		},
		"a download": func(t *testing.T, protocol uint32) ([]core.ExecRequest, ed25519.PublicKey) {
			e := newDLEnv(t, dlOpts{})
			e.router.Consumers = protocol
			if _, err := e.call(t, t.Context(), dlInput("inline"), ""); err != nil {
				t.Fatal(err)
			}
			return append(e.router.Requests, e.streams.reqs...), e.gpub
		},
		"an MCP tool": func(t *testing.T, protocol uint32) ([]core.ExecRequest, ed25519.PublicKey) {
			e := newEnv(t)
			e.router.Consumers = protocol
			_, _ = e.rt.Run(context.Background(), core.RunRequest{Call: "call_1", DH: [32]byte{1},
				Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}},
				Descriptor: core.Descriptor{Workspace: "wsp_t", Principal: principal, Tier: core.TierMCP,
					Connection: core.ConnectionRef{ID: "con_gh", Label: "gh", Connector: "github", Scope: "shared"},
					Op:         &core.OpRef{ID: "github.mcp.write", Version: 1, Kind: "write"},
					MCP:        &core.MCPRef{Server: "github", Tool: "create_issue", Class: "write"}},
				MCP: &core.MCPCall{Server: "github", Tool: "create_issue", Arguments: json.RawMessage(`{}`), TDH: make([]byte, 32), AH: make([]byte, 32)}})
			return e.router.Requests, e.gpub
		},
	}
	for name, requests := range kinds {
		for _, tc := range []struct {
			protocol uint32
			app      string
			want     string
			use      string
		}{{grant.UseProtocol, app, app, grant.UseAgent}, {grant.ConsumerProtocol, app, app, ""}, {grant.ConsumerProtocol, "", "", ""},
			{grant.ConsumerProtocol - 1, app, "", ""}} {
			principal, reader = was, wasReader
			principal.App, reader.App = tc.app, tc.app
			reqs, pub := requests(t, tc.protocol)
			if len(reqs) < 2 && name != "an MCP tool" || len(reqs) == 0 {
				t.Fatalf("%s: %d requests", name, len(reqs))
			}
			for i, r := range reqs {
				g, err := grant.Verify(r.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
					Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: pub}}})
				if err != nil || g.Act.Consumer != tc.want || g.Act.Use != tc.use {
					t.Errorf("%s, protocol %d, app %q: request %d is for %q, use %q (%v), want %q, %q", name, tc.protocol, tc.app, i,
						g.Act.Consumer, g.Act.Use, err, tc.want, tc.use)
				}
			}
		}
	}
}

// A broker that loses its session between two requests of a call gets a last grant that names nobody. The entry keeps the
// consumer of the earlier ones, whose receipts name it: without it an honest log would show consumer_mismatch.
func TestRunKeepsItsConsumer(t *testing.T) {
	was := principal
	t.Cleanup(func() { principal = was })
	principal.App = "app_01"
	answer := mailServer(250)
	var e *mailEnv
	e = newMailEnv(t, mailc.Connector(), func(verb string) mailwire.Result {
		e.router.Consumers = 0
		return answer(verb)
	})
	e.router.Consumers = grant.ConsumerProtocol
	res, err := e.run(t, "mail.message.send", sendInput, core.OutcomeAllow)
	if err != nil || len(res.Grants) < 2 || res.Consumer != "app_01" {
		t.Fatalf("%d grants, for %q, %v", len(res.Grants), res.Consumer, err)
	}
}
