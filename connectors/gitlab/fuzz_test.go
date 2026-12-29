package gitlab_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// FuzzCanonicalProject: the canonicaliser never panics, its output is a positive decimal without leading zeros, and
// it is idempotent.
func FuzzCanonicalProject(f *testing.F) {
	for _, s := range []string{"42", "042", "0", "", "kelso-test/widgets", "9007199254740991", "9007199254740992", "-1", "٤٢"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		got, err := gitlab.CanonicalProject(nil, v)
		if err != nil {
			return
		}
		n, perr := strconv.ParseInt(got, 10, 64)
		if perr != nil || n <= 0 || strconv.FormatInt(n, 10) != got {
			t.Fatalf("CanonicalProject(%q) = %q", v, got)
		}
		if again, err := gitlab.CanonicalProject(nil, got); err != nil || again != got {
			t.Fatalf("not idempotent: %q → %q → %q, %v", v, got, again, err)
		}
	})
}

// FuzzOps runs every op with an untrusted input and an untrusted service answer: nothing panics, every request op
// code builds passes kit.Prepare (route, placeholders, headers), a read op sends only GETs, and every error is a kit
// error class or code (never a raw decoding error with service bytes in it).
func FuzzOps(f *testing.F) {
	f.Add(uint8(0), `{}`, 200, `{"id":7001,"username":"kelso-gl"}`, "")
	f.Add(uint8(1), `{"limit":1,"cursor":"x","search":"a"}`, 200, `[{"id":1,"description":null}]`, "2")
	f.Add(uint8(3), `{"project":42,"state":"all","labels":["a"]}`, 200, `[{"id":1,"assignees":null,"labels":null}]`, "")
	f.Add(uint8(5), `{"project":42,"iid":1}`, 200, `{"id":1,"state":"closed","closed_at":null}`, "")
	f.Add(uint8(7), `{"project":42,"iid":1,"add":["a"]}`, 400, `{"message":{"labels":["are invalid"]}}`, "")
	f.Add(uint8(9), `{"project":42,"iid":1,"name":"tada"}`, 404, `{"message":"404 Award Emoji Name has already been taken Not Found"}`, "")
	f.Add(uint8(11), `{"project":42,"iid":1,"body":"/close"}`, 201, `{"id":1,"noteable_iid":null}`, "")             //nolint:misspell // GitLab's field name
	f.Add(uint8(21), `{"project":42}`, 200, `[{"id":1,"note":{"id":2,"noteable_type":"Issue"}},{"note":null}]`, "") //nolint:misspell // GitLab's field name
	f.Add(uint8(2), `{"project":"a/b"}`, 500, `not json`, "")
	m := loadManifestF(f)
	ops := gitlab.Ops()
	f.Fuzz(func(t *testing.T, which uint8, input string, status int, body, nextPage string) {
		op := ops[int(which)%len(ops)]
		d := op.Definition()
		var mo manifest.Op
		for _, o := range m.Ops {
			if o.ID == d.ID {
				mo = o
			}
		}
		if status < 100 || status > 599 {
			status = 200
		}
		ctx := newStub(t, m, d.ID, func(*kit.Prepared) *kit.Response {
			return &kit.Response{Status: status, Header: http.Header{"X-Next-Page": {nextPage}}, Body: []byte(body)}
		})
		_, _ = op.Describe(ctx, json.RawMessage(input))
		if mo.Kind == manifest.KindWrite {
			_, _ = op.RenderPreview(ctx, json.RawMessage(input))
		}
		_, err := op.Invoke(ctx, json.RawMessage(input))
		if len(ctx.bad) > 0 {
			t.Fatalf("%s built refused requests %v for %q", d.ID, ctx.bad, input)
		}
		for _, p := range ctx.sent {
			if mo.Kind == manifest.KindRead && p.Method != "GET" {
				t.Fatalf("read %s sent %s %s", d.ID, p.Method, p.Path)
			}
		}
		if err != nil {
			var se *kit.Error
			var ce *kit.CallError
			if !errorsAs(err, &se) && !errorsAs(err, &ce) {
				t.Fatalf("%s: unclassified error %T %v", d.ID, err, err)
			}
		}
	})
}

// FuzzQuickActions: whatever GitLab's extractor (as the fake models it) would run, the guard refuses, so a note op
// can never carry a quick action; the guard and the model never panic.
func FuzzQuickActions(f *testing.F) {
	for _, s := range []string{"/close", "a\r\n/merge", "a\r/approve", "```\n/label ~x\n```", "`\n/close\n`", "<p>\n/close\n</p>",
		">>>\n/move g/p\n>>>", "x\n /assign @a", "/Label ~\"two words\"", "a\u2028/close", "\u200b/close", "1/2", "/tmp"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		cmds, _ := fakes.GitLabQuickActions(body)
		if len(cmds) > 0 && !gitlab.HasQuickActionLine(body) {
			t.Fatalf("GitLab would run %v for %q, and the guard lets it through", cmds, body)
		}
	})
}
