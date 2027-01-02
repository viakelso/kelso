package policy

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/connectors/microsoft"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// coverRow is what is decided for one op: the ops it covers, and why an op that looks alike is not among them.
type coverRow struct {
	op       string // without the connector's name, as in covers
	covers   string // with ? when only some calls do (covers_when)
	separate string
}

const (
	ownWords  = "returns only what the call itself wrote"
	anyFolder = "reads messages of any folder or label; the drafts have reads of their own"
	itsItem   = "answers with the item it changed" // the manifest's answers_with
	noText    = "changes the item and answers without its text"
	namesOnly = "a list of places or people, not of their content"
)

// coverTable has every op of every shipped connector. An op that returns or sends the same content as another one names
// it in covers, or says in separate why the two are decided apart. An op with neither has nothing like it.
//
// The tests below fail for an op that isn't here, for covers the manifest doesn't declare, and for an op whose output
// has every field of a read's item with neither. They can't tell the rest, which is for the author and the review: that
// an op with other field names shows the same content, that two ops send to the same place, and that a reason is right.
var coverTable = map[string][]coverRow{
	"atlassian": {
		{"jira.user.get", "", "the connected account itself"},
		{"jira.user.lookup", "", "a user's name for an id"},
		{"jira.project.list", "", namesOnly},
		{"jira.project.get", "", ""},
		{"jira.issue.search", "jira.issue.get", ""},
		{"jira.issue.get", "", ""},
		{"jira.issue.children.list", "jira.issue.get", ""},
		{"jira.issue.remote_link.list", "", ""},
		{"jira.issue.comment.list", "", "comments, which no issue read shows"},
		{"jira.issue.transition.list", "", "the moves an issue allows; of the issue only its status"},
		{"jira.issue.field.list", "jira.issue.get", ""},
		{"jira.attachment.list", "", "names and sizes of files, which no issue read shows"},
		{"jira.attachment.download", "", "a file's bytes"},
		{"jira.attachment.upload", "", ownWords},
		{"jira.issue.create", "", ownWords},
		{"jira.issue.comment.create", "", ownWords},
		{"jira.issue.transition", "", itsItem + "; of the issue only its status"},
		{"jira.issue.assign", "", ""},
		{"jira.issue.labels.update", "", itsItem + "; of the issue only its labels"},
		{"jira.issue.update", "jira.issue.labels.update? jira.issue.assign?", ""},
		{"confluence.space.list", "", namesOnly},
		{"confluence.space.get", "", ""},
		{"confluence.page.get", "", ""},
		{"confluence.page.search", "confluence.page.get", ""},
		{"confluence.page.children.list", "confluence.page.get", ""},
		{"confluence.page.comment.list", "", "comments, which no page read shows"},
		{"confluence.attachment.list", "confluence.attachment.get", ""},
		{"confluence.attachment.get", "", ""},
		{"confluence.attachment.download", "", "a file's bytes"},
		{"confluence.page.create", "", ownWords},
		{"confluence.page.update", "", itsItem},
		{"confluence.page.comment.create", "", ownWords},
		{"confluence.attachment.upload", "", ownWords},
	},
	"github": {
		{"user.get", "", "the connected account itself"},
		{"repo.list", "", namesOnly},
		{"repo.get", "", ""},
		{"repo.collaborator.permission", "", ""},
		{"repo.delete", "", ""},
		{"issue.list", "pull.list issue.get", ""},
		{"issue.get", "pull.get", ""},
		{"issue.sub_issue.list", "issue.get", ""},
		{"issue.parent.get", "issue.get", ""},
		{"issue.create", "", ownWords},
		{"issue.comment.list", "", "comments, which no issue read shows"},
		{"issue.comment.create", "", ownWords},
		{"pull.list", "pull.get", ""},
		{"pull.get", "", ""},
		{"pull.closing_issue.list", "issue.get", ""},
		{"pull.review.list", "", "reviews, which no pull request read shows"},
		{"notification.list", "issue.get pull.get", ""},
		{"link.resolve", "repo.get", ""},
		{"repo.activity.list", "issue.list pull.list issue.comment.list pull.review.list", ""},
		{"milestone.get", "", ""},
		{"assignee.get", "", ""},
		{"issue.close", "", itsItem},
		{"issue.reopen", "", itsItem},
		{"issue.update", "issue.close? issue.reopen? issue.label.add? issue.label.remove? issue.assignee.add? issue.assignee.remove?", itsItem},
		{"issue.label.add", "", itsItem + "; of the issue only its labels"},
		{"issue.label.remove", "", itsItem + "; of the issue only its labels"},
		{"issue.assignee.add", "", itsItem},
		{"issue.assignee.remove", "", itsItem},
		{"issue.reaction.create", "", ""},
		{"issue.comment.reaction.create", "", ""},
		{"pull.merge", "", noText},
		{"search.issues", "issue.get", ""},
		{"pull.checks.get", "", "the single checks; a pull request read shows their counts"},
		{"pull.review.create", "", ownWords},
		{"pull.approve", "pull.review.create?", ownWords},
		{"release.asset.get", "", "a file's name and size"},
		{"release.asset.download", "", "a file's bytes"},
		{"file.get", "", "a file's name and size"},
		{"file.download", "", "a file's bytes"},
		{"release.asset.upload", "", ownWords},
		{"file.put", "", ownWords},
	},
	"gitlab": {
		{"user.get", "", "the connected account itself"},
		{"project.list", "", namesOnly},
		{"project.get", "", ""},
		{"project.member.list", "", ""},
		{"milestone.get", "", ""},
		{"issue.list", "issue.get", ""},
		{"issue.get", "", ""},
		{"issue.create", "", itsItem + "; the call gives people and labels by id, and it names them"},
		{"issue.close", "", itsItem},
		{"issue.reopen", "", itsItem},
		{"issue.update", "issue.close? issue.reopen? issue.labels.update? issue.assignees.update?", itsItem},
		{"issue.labels.update", "", itsItem},
		{"issue.assignees.update", "", itsItem},
		{"issue.react", "", ""},
		{"issue.note.list", "", "notes on issues, which no issue read shows"},
		{"issue.note.create", "", ownWords},
		{"mr.list", "mr.get", ""},
		{"mr.get", "", ""},
		{"mr.close", "", itsItem},
		{"mr.reopen", "", itsItem},
		{"mr.labels.update", "", itsItem},
		{"mr.assignees.update", "", itsItem},
		{"mr.react", "", ""},
		{"mr.note.list", "", "notes on merge requests, which no merge request read shows"},
		{"mr.note.create", "", ownWords},
		{"note.list", "issue.note.list mr.note.list", ""},
		{"mr.approvals.get", "", "who approved, which no merge request read shows"},
		{"mr.approve", "", itsItem + "; of the merge request only its approvals"},
		{"mr.unapprove", "", itsItem + "; of the merge request only its approvals"},
		{"mr.merge", "", noText},
		{"todo.list", "issue.get mr.get issue.note.list mr.note.list", ""},
		{"todo.done", "", itsItem},
		{"mr.pipeline.list", "", "pipelines; a merge request read shows only the last one"},
		{"pipeline.job.list", "", "the jobs of a pipeline"},
		{"issue.children.list", "issue.get", ""},
		{"issue.parent.get", "", "ids only"},
		{"mr.closing_issue.list", "issue.get", ""},
		{"upload.get", "", "a file's name"},
		{"upload.download", "", "a file's bytes"},
		{"file.get", "", "a file's name and size"},
		{"file.download", "", "a file's bytes"},
		{"upload.create", "issue.note.create? mr.note.create?", ownWords},
		{"file.put", "", ownWords},
	},
	"google": {
		{"message.list", "message.get", ""},
		{"message.search", "message.get", ""},
		{"message.get", "", anyFolder},
		{"mail.attachment.download", "", "a file's bytes"},
		{"message.send", "", ""},
		{"thread.get", "message.get", ""},
		{"label.list", "", ""},
		{"message.labels.update", "", itsItem + "; of the message only its labels"},
		{"history.list", "", "ids only"},
		{"calendar.list", "", "names of calendars"},
		{"calendar.event.list", "calendar.event.get", ""},
		{"calendar.event.get", "", ""},
		{"calendar.event.create", "", ownWords},
		{"calendar.event.update", "calendar.event.get?", itsItem + "; an invitation passes it on"},
		{"calendar.event.respond", "", itsItem},
		{"drive.file.search", "drive.file.get", ""},
		{"drive.file.get", "", ""},
		{"drive.file.text.get", "drive.file.get", ""},
		{"message.trash", "", itsItem + "; of the message only its labels"},
		{"message.untrash", "", itsItem + "; of the message only its labels"},
		{"draft.list", "draft.get", ""},
		{"draft.get", "", ""},
		{"draft.raw.get", "draft.get", ""},
		{"draft.create", "", "saves a draft, sends nothing"},
		{"message.attach.send", "message.send", ""},
		{"draft.attach.create", "", "saves a draft, sends nothing"},
		{"draft.update", "", noText},
		{"draft.delete", "", noText},
		{"draft.send", "draft.get draft.raw.get message.send", ""},
		{"calendar.event.delete", "", noText},
	},
	"linear": {
		{"team.list", "", namesOnly},
		{"team.get", "", ""},
		{"state.list", "", ""},
		{"label.list", "", ""},
		{"user.list", "", "all users; viewer.get is the connected account"},
		{"issue.list", "issue.get", ""},
		{"issue.get", "", ""},
		{"issue.children.list", "issue.get", ""},
		{"issue.attachment.list", "", ""},
		{"comment.list", "comment.get", ""},
		{"comment.get", "", ""},
		{"viewer.get", "", "the connected account itself"},
		{"notification.list", "issue.get comment.get", ""},
		{"issue.create", "", itsItem + "; the call gives people and labels by id, and it names them"},
		{"comment.create", "", itsItem + "; of the issue only its title, in the comment's link"},
		{"issue.update", "issue.state.update? issue.assignee.update? issue.labels.update?", itsItem},
		{"issue.state.update", "", itsItem},
		{"issue.assignee.update", "", itsItem},
		{"issue.labels.update", "", itsItem},
		{"reaction.create", "", ""},
		{"issue.uploads", "", "links to an issue's files"},
		{"upload.download", "", "a file's bytes"},
		{"file.upload", "comment.create?", itsItem + "; of the issue only its title, in the comment's link"},
	},
	"mail": {
		{"folder.list", "", ""},
		{"message.list", "message.get", anyFolder},
		{"message.search", "message.get", anyFolder},
		{"message.get", "", anyFolder},
		{"thread.get", "message.get", anyFolder},
		{"changes.list", "", "ids only"},
		{"draft.list", "draft.get", "reads the drafts folder only"},
		{"draft.get", "", "reads the drafts folder only"},
		{"draft.raw.get", "draft.get", ""},
		{"message.flags.update", "", itsItem + "; of the message only its flags"},
		{"message.move", "", noText},
		{"message.trash", "", noText},
		{"message.untrash", "", noText},
		{"draft.create", "", "saves a draft, sends nothing"},
		{"draft.update", "", noText},
		{"draft.delete", "", noText},
		{"message.send", "", ""},
		{"draft.send", "draft.get draft.raw.get message.send", ""},
		{"attachment.download", "", "a file's bytes"},
		{"message.attach.send", "message.send", ""},
		{"draft.attach.create", "", "saves a draft, sends nothing"},
		{"draft.attach.update", "", noText},
		{"message.forward", "message.get message.send", ""},
	},
	"mattermost": {
		{"user.get", "", "the connected account itself"},
		{"user.list", "", "other users; user.get is the connected account"},
		{"team.list", "", ""},
		{"channel.list", "", namesOnly},
		{"channel.get", "", ""},
		{"post.list", "post.get", ""},
		{"post.get", "", ""},
		{"thread.get", "post.get", ""},
		{"account.post.list", "post.list", ""},
		{"post.create", "", ownWords},
		{"post.reply", "post.create", ownWords},
		{"post.update", "", itsItem + "; changes a post that is there, post.create adds one"},
		{"post.react", "", ""},
		{"dm.get", "", "ids only"},
		{"dm.open", "", "opens a conversation, posts nothing"},
		{"dm.post.create", "post.create", ownWords},
		{"file.upload", "post.create", ownWords},
		{"file.info", "", "a file's name and size"},
		{"file.download", "", "a file's bytes"},
	},
	"microsoft": {
		{"message.list", "message.get", ""},
		{"message.search", "message.get", ""},
		{"message.get", "", ""},
		{"thread.get", "message.get", ""},
		{"folder.list", "", namesOnly},
		{"mail.attachment.download", "", "a file's bytes"},
	},
	"notion": {
		{"page.search", "page.get", ""},
		{"database.search", "database.get", ""},
		{"page.get", "", ""},
		{"database.get", "", ""},
		{"database.query", "page.get", ""},
		{"user.get", "", ""},
		{"block.list", "block.get", ""},
		{"comment.list", "", "comments, which no page read shows"},
		{"discussion.get", "comment.list", ""},
		{"block.get", "", "one block; a page read shows its properties"},
		{"file.download", "", "a file's bytes"},
		{"comment.create", "", ownWords},
		{"page.status.update", "", itsItem + "; of the page only its status"},
		{"page.update", "", itsItem + "; a property is a status only if its database says so"},
		{"block.append", "", ownWords},
		{"file.upload", "block.append", ownWords},
	},
	"slack": {
		{"channel.list", "", namesOnly},
		{"channel.get", "", ""},
		{"link.resolve", "channel.get", ""},
		{"message.list", "", ""},
		{"channel.activity.list", "message.list thread.get", ""},
		{"message.post", "", ownWords},
		{"user.list", "", namesOnly},
		{"user.get", "", ""},
		{"message.update", "", "changes a message that is there; message.post adds one"},
		{"reaction.add", "", ""},
		{"auth.get", "", "the connected account itself"},
		{"search.messages", "message.list", ""},
		{"reaction.list", "message.list", ""},
		{"reaction.remove", "", ""},
		{"conversation.mark", "", ""},
		{"dm.message.list", "message.list", ""},
		{"dm.get", "", "ids only"},
		{"dm.open", "", "opens a conversation, posts nothing"},
		{"dm.message.post", "message.post", ""},
		{"thread.get", "message.list", ""},
		{"file.info", "", "a file's name and size"},
		{"file.download", "", "a file's bytes"},
		{"file.upload", "message.post?", ""},
		{"files.upload", "message.post?", ""},
		{"draft.create", "", "keeps a draft; draft.send posts it"},
		{"draft.list", "draft.get", ""},
		{"draft.get", "", "a message not sent yet"},
		{"draft.delete", "", noText},
		{"draft.send", "message.post", noText},
		{"draft.renew", "", "keeps a draft; draft.send posts it"},
		{"draft.discard", "", ""},
	},
	"telegram": {
		{"bot.get", "", "the connected account itself"},
		{"chat.get", "", ""},
		{"chat.admin.list", "", ""},
		{"chat.membership.get", "", "the bot's own rights in a chat"},
		{"update.list", "", "the only read of messages"},
		{"bot.membership.list", "", ""},
		{"message.send", "", itsItem + "; of the chat its name"},
		{"message.reply", "message.send", itsItem + "; of the chat its name"},
		{"message.update", "", itsItem + "; of the chat its name. It changes a message that is there, message.send adds one"},
		{"message.react", "", ""},
		{"document.send", "message.send", itsItem + "; of the chat its name"},
		{"media.group.send", "message.send", itsItem + "; of the chat its name"},
		{"file.get", "", "a file's name and size"},
		{"file.download", "", "a file's bytes"},
	},
}

func shippedConnectors() []kit.Connector {
	return []kit.Connector{
		atlassian.Connector(), github.Connector(), gitlab.Connector(), google.Connector(), linear.Connector(),
		mail.Connector(), mattermost.Connector(), microsoft.Connector(), notion.Connector(), slack.Connector(), telegram.Connector(),
	}
}

// TestCoverTable: every op of every shipped connector is in the table, once, with the covers its manifest declares. A
// new op that nobody compared with the others fails here, and so does a cover that was dropped.
func TestCoverTable(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range catalogManifests(t) {
		seen[m.ID] = true
		rows := map[string]coverRow{}
		for _, r := range coverTable[m.ID] {
			if _, ok := rows[r.op]; ok {
				t.Errorf("%s.%s is listed twice", m.ID, r.op)
			}
			rows[r.op] = r
		}
		for _, op := range m.Ops {
			name := strings.TrimPrefix(op.ID, m.ID+".")
			r, ok := rows[name]
			if !ok {
				t.Errorf("%s: compare it with the connector's other ops and add it to coverTable", op.ID)
				continue
			}
			delete(rows, name)
			var want []string
			for _, c := range strings.Fields(r.covers) {
				want = append(want, m.ID+"."+c)
			}
			got := slices.Clone(op.Covers)
			for _, w := range op.CoversWhen {
				if !slices.Contains(got, w.Op+"?") { // several inputs may reach one op
					got = append(got, w.Op+"?")
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, slices.Sorted(slices.Values(want))) {
				t.Errorf("%s covers %v, the table says %v", op.ID, got, want)
			}
			if (op.AnswersWith != nil) != strings.HasPrefix(r.separate, itsItem) {
				t.Errorf("%s: answers_with %v, the table says %q", op.ID, op.AnswersWith, r.separate)
			}
		}
		for name := range rows {
			t.Errorf("%s.%s is in the table but not in the manifest", m.ID, name)
		}
	}
	for c := range coverTable {
		if !seen[c] {
			t.Errorf("%s is in the table but isn't shipped", c)
		}
	}
}

type outputShape struct {
	Properties map[string]*outputShape `json:"properties"`
	Items      *outputShape            `json:"items"`
}

// objects calls f for the object and every object in it.
func (s *outputShape) objects(f func(*outputShape)) {
	if s == nil {
		return
	}
	if len(s.Properties) > 0 {
		f(s)
	}
	for _, p := range s.Properties {
		p.objects(f)
	}
	s.Items.objects(f)
}

// item returns the fields of the read's item: of an element of items, else of the output itself.
func (s *outputShape) item() []string {
	if l := s.Properties["items"]; l != nil && l.Items != nil {
		s = l.Items
	}
	return slices.DeleteFunc(slices.Sorted(maps.Keys(s.Properties)), func(f string) bool { return f == "truncated" })
}

// shows reports whether an object of the output has every field of item.
func (s *outputShape) shows(item []string) (same bool) {
	s.objects(func(o *outputShape) {
		// With more than twice the fields it is another thing that has an author and a date too.
		same = same || len(o.Properties) <= 2*len(item) &&
			!slices.ContainsFunc(item, func(f string) bool { return o.Properties[f] == nil })
	})
	return same
}

// outputShapes are the outputs of the connector's ops, by op id.
func outputShapes(c kit.Connector) map[string]*outputShape {
	out := map[string]*outputShape{}
	for _, o := range c.Ops {
		d := o.Definition()
		var s outputShape
		if json.Unmarshal(d.OutputSchema, &s) == nil {
			out[d.ID] = &s
		}
	}
	return out
}

// unexplained returns the reads whose whole item the op's output has although the op neither covers them nor says why
// not.
func unexplained(
	c kit.Connector, ix *CoverIndex, ops map[string]manifest.Op, rows map[string]coverRow,
) map[string][]string {
	// Two lists of the same item cover the same read; neither needs the other.
	related := func(a, b string) bool {
		of := func(op string) []string {
			ids := []string{op}
			for _, c := range ix.Covered(op) {
				ids = append(ids, c.ID)
			}
			return ids
		}
		return slices.ContainsFunc(of(a), func(id string) bool { return slices.Contains(of(b), id) })
	}
	shapes := outputShapes(c)
	out := map[string][]string{}
	for id, s := range shapes {
		if rows[id].separate != "" {
			continue
		}
		for read, r := range shapes {
			item := r.item()
			// Three fields or fewer (an id, a name, a type) are in most outputs. An explicit op is only allowed by a rule
			// that means it, so nothing follows it.
			if ops[read].Kind != "read" || ops[read].Explicit || len(item) < 4 || related(id, read) ||
				rows[read].separate == namesOnly {
				continue
			}
			if s.shows(item) {
				out[id] = append(out[id], read)
			}
		}
	}
	return out
}

func shippedOps(t testing.TB) map[string]manifest.Op {
	ops := map[string]manifest.Op{}
	for _, m := range catalogManifests(t) {
		for _, op := range m.Ops {
			ops[op.ID] = op
		}
	}
	return ops
}

// TestSameOutputIsCovered: an op whose output has every field of a read's item covers that read, or the table says why
// not.
func TestSameOutputIsCovered(t *testing.T) {
	ix, ops := NewCoverIndex(catalogManifests(t)...), shippedOps(t)
	for _, c := range shippedConnectors() {
		rows := map[string]coverRow{}
		for _, r := range coverTable[c.ID] {
			rows[c.ID+"."+r.op] = r
		}
		for id, reads := range unexplained(c, ix, ops, rows) {
			t.Errorf("%s returns what %v return: declare covers, or say in coverTable why they are separate", id, reads)
		}
	}
}

// TestItemAnswersAreDeclared: a write whose output has every field of a read's item says so in answers_with, whether or
// not it covers that read, or the table says why its text is no item of somebody else's. Otherwise the answer shows what
// the policy doesn't allow to be read, when the write runs because it is set by name or because it covers nothing.
func TestItemAnswersAreDeclared(t *testing.T) {
	ops, declared := shippedOps(t), 0
	for _, c := range shippedConnectors() {
		rows, shapes := map[string]coverRow{}, outputShapes(c)
		for _, r := range coverTable[c.ID] {
			rows[c.ID+"."+r.op] = r
		}
		for id, s := range shapes {
			if ops[id].Kind != manifest.KindWrite {
				continue
			}
			for read, r := range shapes {
				item := r.item()
				if ops[read].Kind != manifest.KindRead || ops[read].Explicit || len(item) < 4 || !s.shows(item) {
					continue
				}
				if ops[id].AnswersWith != nil {
					declared++
				} else if rows[id].separate == "" {
					t.Errorf("%s returns the item of %s: declare answers_with, or say in coverTable why not", id, read)
				}
			}
		}
	}
	if declared == 0 {
		t.Error("no write that answers with an item was found")
	}
}

// ownAnswers are the writes whose answer holds text or people without answers_with, each with why that shows a caller without the
// right to read nothing it didn't bring.
var ownAnswers = map[string]string{
	"atlassian.jira.attachment.upload":       ownFile + ", and the connected account",
	"atlassian.jira.issue.comment.create":    ownAccount,
	"atlassian.confluence.attachment.upload": ownFile,
	"github.issue.create":                    "a new issue has the labels the call gave",
	"gitlab.issue.react":                     ownAccount,
	"gitlab.issue.note.create":               ownAccount,
	"gitlab.mr.react":                        ownAccount,
	"gitlab.mr.note.create":                  ownAccount,
	"gitlab.upload.create":                   ownFile + " and its note, and the connected account",
	"gitlab.file.put":                        "the title is the first line of the call's message",
	"mattermost.post.create":                 ownAccount,
	"mattermost.post.reply":                  ownAccount,
	"mattermost.post.react":                  ownAccount,
	"mattermost.file.upload":                 ownAccount,
	"notion.comment.create":                  "the text is the call's body",
	"notion.block.append":                    "the blocks the call gave",
	"notion.file.upload":                     ownFile + " and its caption",
	"slack.files.upload":                     ownFile,
}

const (
	ownAccount = "the connected account, which wrote it"
	ownFile    = "the file the call gave"
)

// TestAnswersWithContentAreDeclared: a write whose answer has a field of the content map that isn't the same field of its input says
// in answers_with what stays for a caller that may not read, or is in ownAnswers. A list counts as somebody else's even when the
// input has one of the same name: the answer can hold more than the call gave. What the content map doesn't name it can't find.
func TestAnswersWithContentAreDeclared(t *testing.T) {
	ops, used := shippedOps(t), map[string]bool{}
	for _, c := range shippedConnectors() {
		for _, o := range c.Ops {
			d := o.Definition()
			op := ops[d.ID]
			if op.Kind != manifest.KindWrite || op.AnswersWith != nil || op.Content == nil {
				continue
			}
			var in, out outputShape
			if json.Unmarshal(d.InputSchema, &in) != nil || json.Unmarshal(d.OutputSchema, &out) != nil {
				t.Fatalf("%s: no schemas", d.ID)
			}
			var theirs []string
			for _, path := range slices.Concat(op.Content.FreeText, slices.Collect(maps.Keys(op.Content.PII))) {
				if out.has(path) && (strings.Contains(path, "[*]") || !in.has(path)) {
					theirs = append(theirs, path)
				}
			}
			if len(theirs) == 0 {
				continue
			}
			used[d.ID] = true
			if ownAnswers[d.ID] == "" {
				slices.Sort(theirs)
				t.Errorf("%s answers with %v: declare answers_with, or say in ownAnswers why not", d.ID, theirs)
			}
		}
	}
	for id := range ownAnswers {
		if !used[id] {
			t.Errorf("%s is in ownAnswers and needs no reason", id)
		}
	}
	if !slices.ContainsFunc(slices.Collect(maps.Values(ops)), func(o manifest.Op) bool { return o.ID == "github.issue.label.add" && o.AnswersWith != nil }) {
		t.Error("github.issue.label.add answers with the issue's other labels and doesn't say so")
	}
}

// has reports whether the object has a field at the path, its names joined by dots, [*] after the name of a list.
func (s *outputShape) has(path string) bool {
	for _, name := range strings.Split(strings.ReplaceAll(path, "[*]", ""), ".") {
		for s != nil && s.Items != nil {
			s = s.Items
		}
		if s == nil || s.Properties[name] == nil {
			return false
		}
		s = s.Properties[name]
	}
	return true
}

// TestInboxesFollowTheItems: an inbox shows the titles of issues and pull requests, so a rule on reading those holds for it.
// The pairs stand here, since comparing outputs doesn't find an op that shows one field of an item.
func TestInboxesFollowTheItems(t *testing.T) {
	ix, ops := NewCoverIndex(catalogManifests(t)...), shippedOps(t)
	for _, pair := range [][2]string{
		{"github.notification.list", "github.issue.get"}, {"github.notification.list", "github.pull.get"},
		{"gitlab.todo.list", "gitlab.issue.get"}, {"gitlab.todo.list", "gitlab.mr.get"},
		{"linear.notification.list", "linear.issue.get"},
	} {
		inbox, read := pair[0], pair[1]
		for _, outcome := range []core.Outcome{core.OutcomeDeny, core.OutcomeAsk} {
			p := coversPolicy(t, ix, fmt.Sprintf("version: 1\nconnections: { svc: {} }\npermissions: { shortcut: full-access }\n"+
				"rules: [ { id: inbox, match: { op: { id: [%s] } }, outcome: allow }, { id: r, match: { op: { id: [%s] } }, outcome: %s } ]\n",
				inbox, read, outcome))
			got := decide(p, callOf(strings.Split(inbox, ".")[0], coveredRef(ops[inbox])))
			if got.Outcome != outcome || !slices.Contains(got.DecidedAs, read) {
				t.Errorf("%s with %s set to %s: %s as %v", inbox, read, outcome, got.Outcome, got.DecidedAs)
			}
		}
	}
}

// TestSameOutputIsFound: without the declared covers the comparison names the ops that need them, so an op added later
// is found too.
func TestSameOutputIsFound(t *testing.T) {
	found := unexplained(github.Connector(), nil, shippedOps(t), nil)
	for id, read := range map[string]string{
		"github.repo.list":        "github.repo.get",
		"github.issue.parent.get": "github.issue.get",
		"github.issue.close":      "github.issue.get",
	} {
		if !slices.Contains(found[id], read) {
			t.Errorf("%s: found %v, want %s", id, found[id], read)
		}
	}
}
