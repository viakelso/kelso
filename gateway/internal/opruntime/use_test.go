package opruntime_test

import (
	"context"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
)

// A run that sends anything is one use, whatever it sends and however much. Else an agent that only reads files, say, would
// lose its access while it works. What describes a call, before it is allowed, is none.
func TestEveryKindOfRunIsOneUse(t *testing.T) {
	type world struct {
		rt   *opruntime.Runtime
		p    core.Principal
		def  core.OpDef
		op   kit.AnyOp
		in   string
		sent func() int
	}
	resolve := func(w world, err error) world {
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	ctx := context.Background()
	kinds := map[string]func(t *testing.T) world{
		"a request": func(t *testing.T) world {
			e := newEnv(t)
			def, op, err := e.cat.Resolve(ctx, principal, "gh", "github.repo.get", 0)
			return resolve(world{e.rt, principal, def, op, `{"owner":"acme","name":"api"}`, func() int { return len(e.router.Requests) }}, err)
		},
		"mail verbs": func(t *testing.T) world {
			e := newMailEnv(t, mailc.Connector(), mailServer(250))
			def, op, err := e.cat.Resolve(ctx, principal, e.conn, "mail.message.send", 0)
			return resolve(world{e.rt, principal, def, op, sendInput, func() int { return len(e.router.Requests) }}, err)
		},
		"an upload": func(t *testing.T) world {
			e := newUpEnv(t)
			def, op, err := e.cat.Resolve(ctx, reader, "demo", "demo.file.attach", 0)
			return resolve(world{e.rt, reader, def, op, upInput, func() int { return len(e.up.reqs) }}, err)
		},
		"an upload by mail": func(t *testing.T) world {
			e := newMailFilesEnv(t, grant.MailFilesProtocol)
			def, op, err := e.cat.Resolve(ctx, reader, "c", "mail.message.attach.send", 0)
			return resolve(world{e.rt, reader, def, op, attachInput, func() int { return len(e.up.reqs) }}, err)
		},
	}
	for _, deliver := range []string{kit.DeliverMetadata, kit.DeliverInline, kit.DeliverHandle} {
		kinds["a download, "+deliver] = func(t *testing.T) world {
			e := newDLEnv(t, dlOpts{})
			def, op, err := e.cat.Resolve(ctx, reader, "demo", "demo.file.download", 0)
			return resolve(world{e.rt, reader, def, op, string(dlInput(deliver)), func() int { return len(e.router.Requests) }}, err)
		}
	}
	for name, make := range kinds {
		t.Run(name, func(t *testing.T) {
			w, uses := make(t), 0
			ctx := core.WithCall(ctx, "call_a")
			d, _, err := w.rt.Describe(ctx, w.p, w.def, w.op, json.RawMessage(w.in))
			if err != nil {
				t.Fatal(err)
			}
			in := json.RawMessage(w.in)
			if d.File != nil && len(d.File.Staged()) > 0 {
				if in, err = opruntime.FillStageSHA(in, d.File.Staged()); err != nil {
					t.Fatal(err)
				}
			}
			described := w.sent()
			ctx = accessuse.WhenSigned(ctx, func(context.Context) { uses++ })
			_, _ = w.rt.Run(ctx, core.RunRequest{Call: "call_a", Descriptor: d, Def: w.def, Op: w.op, Input: in,
				Decision: core.Decision{Outcome: core.OutcomeAllow}, DH: [32]byte{7}})
			if w.sent() == described {
				t.Fatal("the run sent nothing, so it shows nothing")
			}
			if uses != 1 {
				t.Errorf("%d uses, want 1", uses)
			}
		})
	}
}
