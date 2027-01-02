package pipeline_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	cfakes "viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen/markers"
)

// fakeService is a connector on its fake service.
type fakeService struct {
	connector kit.Connector
	auth      string
	conn      func(*catalog.Connection)
}

func fakeServices() map[string]fakeService {
	return map[string]fakeService{
		"github": {github.Connector(), "Bearer " + cfakes.GitHubToken, nil},
		"gitlab": {gitlab.Connector(), "Bearer " + cfakes.GitLabToken, func(c *catalog.Connection) { c.Config = map[string]string{"host": cfakes.HostGitLab} }},
		"atlassian": {atlassian.Connector(), "Basic " + base64.StdEncoding.EncodeToString([]byte(cfakes.JiraCloudCredential)),
			func(c *catalog.Connection) { c.Config = map[string]string{"host": cfakes.HostAtlassianCloud} }},
		"linear":   {linear.Connector(), "Bearer " + cfakes.LinearToken, nil},
		"notion":   {notion.Connector(), "Bearer " + cfakes.NotionToken, nil},
		"google":   {google.Connector(), "Bearer " + cfakes.GoogleToken, func(c *catalog.Connection) { c.AccountID = strings.ToLower(cfakes.GmailAddress) }},
		"telegram": {telegram.Connector(), "", nil},
		"mail": {mail.Connector(), "", func(c *catalog.Connection) {
			c.Config = map[string]string{"login": "me@example.com", "imap_host": "imap.example.com"}
		}},
	}
}

// fullAccess is a world whose connection is on the connector's fake service, under the real policy that allows everything.
// The manifest is altered by alter.
func fullAccess(t *testing.T, connector string, alter func(*manifest.Manifest)) *world {
	t.Helper()
	s := fakeServices()[connector]
	mf, err := manifests.Get(connector, 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	m.ProviderRules = nil // a service's rule begins on a day; this test holds on any
	if alter != nil {
		alter(&m)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: s.connector, Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldReg(t, connector, s.conn, reg)
	doc, err := policy.ParseDocument([]byte("version: 1\nconnections: { " + string(w.conn.Ref.ID) + ": {} }\npermissions: { shortcut: full-access }\n"))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Compile(doc)
	if err != nil {
		t.Fatal(err)
	}
	src := policy.NewStaticSource()
	src.Set(w.wsp, pol)
	eng := policy.NewEngine(src)
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		return eng.Decide(context.Background(), d, dc)
	}

	upstream := fakeBroker(cfakes.Start(t), s.auth)
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		if req.Exec.GetMail() != nil {
			return aMailbox(req)
		}
		h := req.Exec.GetHttp()
		if connector == "telegram" { // the token is part of the path
			u, err := url.Parse(h.GetUrl())
			if err != nil {
				return core.ExecResult{}, err
			}
			u.Path = "/bot" + cfakes.TelegramBotToken + u.Path
			h.Url = u.String()
		}
		if m.Headers != nil {
			for name, v := range m.Headers.Fixed {
				h.Headers = append(h.Headers, &brokerv1.Header{Name: name, Value: v})
			}
		}
		return upstream(req)
	}
	return w
}

// aMailbox answers for a mailbox with one message, which has a keyword of somebody's.
func aMailbox(req core.ExecRequest) (core.ExecResult, error) {
	res := mailwire.Result{Status: mailwire.StatusOK}
	switch req.Exec.GetMail().GetVerb() {
	case mailwire.VerbFetchMeta:
		res.Messages = []mailwire.Message{{UID: 5, Envelope: &mailwire.Envelope{Subject: "Lunch", MessageID: "<m1@example.com>"},
			Structure: &mailwire.Part{Section: "1", Type: "text/plain", Params: map[string]string{"charset": "utf-8"}}}}
	case mailwire.VerbFetchText:
		res.Texts = []mailwire.Text{{Part: "1", Data: []byte("On Friday?")}}
	case mailwire.VerbStoreFlags:
		res.Flags = []mailwire.FlagChange{{UID: 5, Flags: []string{`\Seen`, "Layoffs"}}}
	}
	body, err := json.Marshal(res)
	return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
		Mail: &brokerv1.MailResponse{Status: res.Status, BodySize: uint64(len(body))}}, Body: body}, err
}

// A change whose answer shows what was there before (an issue's other labels, a message's flags, the status it had) gives that to
// a login that may read, byte for byte as if the manifest said nothing, and to one that may not only what it did.
func TestAnswersKeepWhatWasThereFromALoginThatMayNotRead(t *testing.T) {
	supergroup := `"chat_id":` + strconv.Itoa(cfakes.TelegramSupergroup)
	jira := `"project":"` + cfakes.JiraProjectKel + `","issue":"` + cfakes.JiraIssuePlain + `"`
	review := `"project":45,"iid":1`
	for _, c := range []struct {
		op, input string
		hidden    string // comma-separated: the fields that only the reader gets
		stays     string // comma-separated: the fields that both get
	}{
		{"github.issue.label.add", `{"owner":"kelso-test","name":"widgets","number":1,"labels":["P1"]}`, "labels", "repo,number"},
		{"github.issue.label.remove", `{"owner":"kelso-test","name":"widgets","number":1,"label":"Bug"}`, "labels", "repo,number"},
		{"atlassian.jira.issue.labels.update", `{` + jira + `,"add":["board"]}`, "labels", "issue_id,key,changed"},
		{"atlassian.jira.issue.transition", `{` + jira + `,"transition":"` + cfakes.JiraTransitionStart + `","to":"In Progress"}`, "from", "issue_id,key,status,changed"},
		{"notion.page.status.update", `{"page":"` + cfakes.NotionTask1 + `","property":"Status","status":"Done"}`, "from", "page_id,changed"},
		{"google.message.labels.update", `{"id":"` + cfakes.GmailInvoice + `","add":["STARRED"]}`, "labels", "id"},
		{"google.message.trash", `{"id":"` + cfakes.GmailInvoice + `"}`, "labels", "id"},
		{"google.message.untrash", `{"id":"` + cfakes.GmailPlain + `"}`, "labels", "id"},
		{"mail.message.flags.update", `{"id":"INBOX/7/5","add":["\\Seen"]}`, "labels", "id"},
		{"gitlab.mr.approve", `{` + review + `,"sha":"2222222222222222222222222222222222222222"}`, "approvals_left,approved", "changed,user_has_approved"},
		{"gitlab.issue.create", `{"project":42,"title":"Uploader stalls","assignee_ids":[7001]}`, "assignees", "iid,url"},
		{"linear.issue.create", `{"team":"ENG","title":"Uploader stalls","labels":["` + cfakes.LinearLabelUrgent + `"],"assignee":"` + cfakes.LinearBob + `"}`,
			"assignee,labels,state.name", "identifier,state.id"},
		{"linear.comment.create", `{"issue":"ENG-1","body":"Fixed."}`, "url", "id,issue"}, // the link has the issue's title
		{"telegram.message.send", `{` + supergroup + `,"text":"Deployed."}`, "chat.title", "message_id,chat.id"},
		{"telegram.message.reply", `{` + supergroup + `,"message_id":10,"text":"On it."}`, "chat.title", "message_id,chat.id"},
		{"telegram.message.update", `{` + supergroup + `,"message_id":11,"text":"The runner is back."}`, "chat.title", "message_id,chat.id"},
	} {
		t.Run(c.op, func(t *testing.T) {
			connector, _, _ := strings.Cut(c.op, ".")
			answer := func(mayRead bool, alter func(*manifest.Manifest)) map[string]any {
				t.Helper()
				w := fullAccess(t, connector, alter)
				p := w.principal()
				if !mayRead {
					con := string(w.conn.Ref.ID)
					p.Constraints = core.Constraints{Connections: []string{con}, May: map[string][]string{
						con: {manifest.CategoryWrite, manifest.CategoryOutward, manifest.CategoryHighRisk}}}
				}
				resp, err := w.callAs(p, c.op, c.input)
				if err == nil && resp.Status == pipeline.StatusApprovalRequired { // the floor asks for some
					resp, err = w.approveAndExecute(resp.Approval.ID)
				}
				if err != nil || resp.Status != pipeline.StatusOK {
					t.Fatalf("may read %v: %v %+v", mayRead, err, resp)
				}
				var out map[string]any
				if err := json.Unmarshal(resp.Output, &out); err != nil {
					t.Fatal(err)
				}
				return out
			}
			silent := func(m *manifest.Manifest) {
				for i := range m.Ops {
					if m.Ops[i].ID == c.op {
						m.Ops[i].AnswersWith = nil
					}
				}
			}
			today, reader, writer := answer(true, silent), answer(true, nil), answer(false, nil)
			if a, b := asJSON(t, today), asJSON(t, reader); a != b {
				t.Errorf("one that may read got %s, and gets %s", a, b)
			}
			for _, f := range strings.Split(c.hidden, ",") {
				if at(reader, f) == nil || at(reader, f) == markers.ReadNotAllowed || at(writer, f) != markers.ReadNotAllowed {
					t.Errorf("%s: %v for one that may read, %v for one that may not", f, at(reader, f), at(writer, f))
				}
			}
			if u, _ := at(reader, "url").(string); c.op == "linear.comment.create" && !strings.Contains(u, "uploader-drops-the-last-chunk") {
				t.Errorf("the link %q has no title in it, so leaving it out shows nothing", u)
			}
			for _, f := range strings.Split(c.stays, ",") {
				if at(writer, f) == nil || at(writer, f) == markers.ReadNotAllowed {
					t.Errorf("%s: %v for one that may not read", f, at(writer, f))
				}
			}
		})
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// at is the value at the path, its names joined by dots.
func at(v any, path string) any {
	for _, name := range strings.Split(path, ".") {
		o, _ := v.(map[string]any)
		v = o[name]
	}
	return v
}

// A change that reads something beside its target needs the right to read, and its refusal says so before anything is sent:
// linking another page of Notion does. A milestone and an assignee of a GitHub issue are looked up in the issue's own repository,
// so setting them doesn't.
func TestAChangeThatReadsSomethingElseNeedsRead(t *testing.T) {
	writer := func(w *world) core.Principal {
		p, con := w.principal(), string(w.conn.Ref.ID)
		p.Constraints = core.Constraints{Connections: []string{con}, May: map[string][]string{
			con: {manifest.CategoryWrite, manifest.CategoryOutward, manifest.CategoryHighRisk}}}
		return p
	}
	wrote := func(w *world) (n int) {
		for _, r := range w.router.Requests {
			if r.Exec.GetHttp().GetMethod() == "PATCH" {
				n++
			}
		}
		return n
	}
	w := fullAccess(t, "notion", nil)
	link := `{"page":"` + cfakes.NotionTask1 + `","fields":{"Related":["` + cfakes.NotionTask2 + `"]},"if_updated_at":"2026-01-13T13:30:00.000Z"}`
	_, err := w.callAs(writer(w), "notion.page.update", link)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.PolicyDenied || ke.Rule != core.RuleMay || !strings.Contains(ke.Detail, "no right to read") ||
		ke.DecidedBy() == nil || wrote(w) != 0 {
		t.Errorf("linking a page without the right to read: %v, %d changes sent", err, wrote(w))
	}
	if resp, err := w.callAs(w.principal(), "notion.page.update", link); err != nil || resp.Status != pipeline.StatusOK || wrote(w) != 1 {
		t.Errorf("linking a page with it: %v %+v", err, resp)
	}

	w = fullAccess(t, "github", nil)
	w.repos.push = true
	set := `{"owner":"kelso-test","name":"widgets","number":1,"fields":{"milestone":2,"assignees":["kelso-octo"]},"if_updated_at":"2026-01-15T09:30:00Z"}`
	if resp, err := w.callAs(writer(w), "github.issue.update", set); err != nil || resp.Status != pipeline.StatusOK || wrote(w) != 1 {
		t.Errorf("a milestone and an assignee without the right to read: %v %+v", err, resp)
	}
}
