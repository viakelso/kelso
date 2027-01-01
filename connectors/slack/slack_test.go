package slack_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/manifest"
)

// loadManifest decodes the embedded first-party manifest (unknown fields are an error).
func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	m, err := manifests.Get(slack.ID, slack.Major)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(m.JSON))
	dec.DisallowUnknownFields()
	var out manifest.Manifest
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func backend(token string) func(t testing.TB) *conformance.Backend {
	return func(t testing.TB) *conformance.Backend {
		env := fakes.Start(t)
		return &conformance.Backend{Client: env.Client(), Credential: token, Variant: "token"}
	}
}

const (
	general = fakes.SlackGeneral
	finance = fakes.SlackFinance
	parent  = "1768469400.000100" // the thread parent in #general
	botPost = "1768470000.000101" // the bot suite's first post
)

// TestConformance runs the conformance kit twice: with a user token, which reads #general and the private #finance
// but lacks chat:write, and with a bot token, which is a member of #general only and may post. Case names are
// unique across both suites (they share testdata/slack/).
//
// Reads: projections, cursor paging, threads (the user suite's list, paged and thread cases); "post and
// reply: request shapes, previews; not a member is refused; a channel name or blank text is refused" (the bot
// suite's post cases); "ok:false maps to the core error classes" (the not_found and forbidden cases).
func TestConformance(t *testing.T) {
	m := loadManifest(t)
	t.Run("user", func(t *testing.T) {
		conformance.Run(t, conformance.Suite{
			Connector: slack.Connector(), Manifest: m, Backend: backend(fakes.SlackUserToken),
			Cases: []conformance.Case{
				{Name: "channel_activity", Op: "slack.channel.activity.list", Input: `{"channel":"` + general + `","since":"2026-01-01T00:00:00Z","until":"2026-01-16T00:00:00Z"}`},
				{Name: "channel_list", Op: "slack.channel.list", Input: `{}`},
				{Name: "channel_list_paged", Op: "slack.channel.list", Input: `{"limit":1}`, Pages: 1},
				{Name: "channel_list_minimal", Op: "slack.channel.list", Input: `{"types":["private"],"fields":"minimal"}`},
				{Name: "channel_list_bad_type", Op: "slack.channel.list", Input: `{"types":["dm"]}`, WantError: "invalid_input"},
				{Name: "channel_get", Op: "slack.channel.get", Input: `{"channel":"` + general + `"}`},
				{Name: "channel_get_private_full", Op: "slack.channel.get", Input: `{"channel":"` + finance + `","fields":"full"}`},
				{Name: "channel_get_not_found", Op: "slack.channel.get", Input: `{"channel":"C0NOSUCHCH"}`, WantError: "not_found"},
				{Name: "channel_get_name", Op: "slack.channel.get", Input: `{"channel":"#general"}`, WantError: "invalid_input"},
				{Name: "channel_get_user_id", Op: "slack.channel.get", Input: `{"channel":"U0KELSOUSR"}`, WantError: "invalid_input"},
				{Name: "link_channel", Op: "slack.link.resolve", Input: `{"link":"https://kelso-test.slack.com/archives/` + general + `"}`},
				{Name: "link_reply", Op: "slack.link.resolve", Input: `{"link":"https://kelso-test.slack.com/archives/` + general + `/p1768469460000200?thread_ts=1768469400.000100&cid=` + general + `"}`},
				{Name: "link_browser", Op: "slack.link.resolve", Input: `{"link":"https://app.slack.com/client/T0KELSO01/` + finance + `"}`},
				{Name: "link_not_found", Op: "slack.link.resolve", Input: `{"link":"https://kelso-test.slack.com/archives/C0NOSUCHCH"}`, WantError: "not_found"},
				{Name: "link_other_workspace", Op: "slack.link.resolve", Input: `{"link":"https://other.slack.com/archives/` + general + `"}`, WantError: "invalid_input"},
				{Name: "link_other_team", Op: "slack.link.resolve", Input: `{"link":"https://app.slack.com/client/T0OTHERWS1/` + general + `"}`, WantError: "invalid_input"},
				{Name: "link_contradiction", Op: "slack.link.resolve", Input: `{"link":"https://kelso-test.slack.com/archives/` + general + `/p1768469460000200?thread_ts=1768469400.000100&cid=` + finance + `"}`, WantError: "invalid_input"},
				{Name: "link_other_host", Op: "slack.link.resolve", Input: `{"link":"https://kelso-test.slack.com.example.com/archives/` + general + `"}`, WantError: "invalid_input"},
				{Name: "link_user_in_host", Op: "slack.link.resolve", Input: `{"link":"https://kelso-test.slack.com@example.com/archives/` + general + `"}`, WantError: "invalid_input"},
				{Name: "link_no_channel", Op: "slack.link.resolve", Input: `{"link":"https://kelso-test.slack.com/team/U0KELSOUSR"}`, WantError: "invalid_input"},
				{Name: "message_list", Op: "slack.message.list", Input: `{"channel":"` + general + `"}`},
				{Name: "message_list_paged", Op: "slack.message.list", Input: `{"channel":"` + general + `","limit":2}`, Pages: 1},
				{Name: "message_list_minimal", Op: "slack.message.list", Input: `{"channel":"` + general + `","fields":"minimal"}`},
				{Name: "message_list_thread", Op: "slack.message.list", Input: `{"channel":"` + general + `","thread_ts":"` + parent + `"}`},
				{Name: "message_list_thread_not_found", Op: "slack.message.list", Input: `{"channel":"` + general + `","thread_ts":"1.000001"}`, WantError: "not_found"},
				{Name: "message_list_private", Op: "slack.message.list", Input: `{"channel":"` + finance + `"}`},
				{Name: "message_list_bad_ts", Op: "slack.message.list", Input: `{"channel":"` + general + `","oldest":"yesterday"}`, WantError: "invalid_input"},
				{Name: "message_list_unknown_field", Op: "slack.message.list", Input: `{"channel":"` + general + `","inclusive":true}`, WantError: "invalid_input"},
				{Name: "message_post_missing_scope", Op: "slack.message.post", Input: `{"channel":"` + general + `","text":"hello"}`, WantError: "source_forbidden"},
				{Name: "message_update_missing_scope", Op: "slack.message.update", Input: `{"channel":"` + general + `","ts":"` + parent + `","text":"edited"}`, WantError: "source_forbidden"},
				{Name: "reaction_add_missing_scope", Op: "slack.reaction.add", Input: `{"channel":"` + general + `","timestamp":"` + parent + `","name":"eyes"}`, WantError: "source_forbidden"},
				// 1.23.0: pseudo-drafts need chat:write, which this token lacks; it schedules nothing, so it lists none.
				{Name: "draft_create_missing_scope", Op: "slack.draft.create", Input: `{"channel":"` + general + `","text":"hello"}`, WantError: "source_forbidden"},
				{Name: "draft_list_none", Op: "slack.draft.list", Input: `{}`},
				{Name: "draft_get_not_found", Op: "slack.draft.get", Input: `{"channel":"` + general + `","id":"Q0KELSO0001"}`, WantError: "not_found"},
				{Name: "draft_delete_not_found", Op: "slack.draft.delete", Input: `{"channel":"` + general + `","id":"Q0KELSO0001"}`, WantError: "not_found"},
				{Name: "draft_send_not_found", Op: "slack.draft.send", Input: `{"channel":"` + general + `","id":"Q0KELSO0001"}`, WantError: "not_found"},
				{Name: "draft_renew_not_found", Op: "slack.draft.renew", Input: renewRecord(general, "Q0KELSO0001", "", "hello"), WantError: "not_found"},
				{Name: "draft_discard_not_found", Op: "slack.draft.discard", Input: renewRecord(general, "Q0KELSO0001", "", "hello"), WantError: "not_found"},
				{Name: "user_list", Op: "slack.user.list", Input: `{}`},
				{Name: "user_list_paged_full", Op: "slack.user.list", Input: `{"limit":2,"fields":"full"}`, Pages: 1},
				{Name: "user_list_minimal", Op: "slack.user.list", Input: `{"fields":"minimal"}`},
				{Name: "user_get", Op: "slack.user.get", Input: `{"user":"` + fakes.SlackUserID + `"}`},
				{Name: "user_get_outsider", Op: "slack.user.get", Input: `{"user":"` + fakes.SlackOutsiderID + `"}`},
				{Name: "user_get_not_found", Op: "slack.user.get", Input: `{"user":"U0NOSUCHUS"}`, WantError: "not_found"},
				{Name: "user_get_handle", Op: "slack.user.get", Input: `{"user":"@alice"}`, WantError: "invalid_input"},
				{Name: "search_messages_missing_scope", Op: "slack.search.messages", Input: `{"text":"budget"}`, WantError: "source_forbidden"},
				{Name: "dm_message_list_missing_scope", Op: "slack.dm.message.list", Input: `{"oldest":"1768469000.000000"}`, WantError: "source_forbidden"},
				{Name: "reaction_list_missing_scope", Op: "slack.reaction.list", Input: `{}`, WantError: "source_forbidden"},
				{Name: "auth_get", Op: "slack.auth.get", Input: `{}`},
				{Name: "reaction_remove_missing_scope", Op: "slack.reaction.remove", Input: `{"channel":"` + general + `","timestamp":"` + parent + `","name":"eyes"}`, WantError: "source_forbidden"},
				{Name: "dm_get_missing_scope", Op: "slack.dm.get", Input: `{"user":"` + fakes.SlackOutsiderID + `"}`, WantError: "source_forbidden"},
				{Name: "dm_open_missing_scope", Op: "slack.dm.open", Input: `{"user":"` + fakes.SlackOutsiderID + `"}`, WantError: "source_forbidden"},
				{Name: "dm_message_post_missing_scope", Op: "slack.dm.message.post", Input: `{"user":"` + fakes.SlackOutsiderID + `","text":"hi"}`, WantError: "source_forbidden"},
				{Name: "conversation_mark_missing_scope", Op: "slack.conversation.mark", Input: `{"channel":"` + general + `","ts":"` + parent + `"}`, WantError: "source_forbidden"},
				{Name: "thread_get", Op: "slack.thread.get", Input: `{"channel":"` + general + `","ts":"` + parent + `","limit":1}`, Pages: 1},
				// Files. A download's file step needs a file runtime (download_test.go runs it with a FileCtx);
				// here its metadata step and the refusals before any file step.
				{Name: "file_info", Op: "slack.file.info", Input: `{"channel":"` + general + `","file":"` + fakes.SlackFileReport + `"}`},
				{Name: "file_info_private", Op: "slack.file.info", Input: `{"channel":"` + finance + `","file":"` + fakes.SlackFileBudget + `"}`},
				{Name: "file_info_other_channel", Op: "slack.file.info", Input: `{"channel":"` + general + `","file":"` + fakes.SlackFileBudget + `"}`, WantError: "file_not_in_target"},
				{Name: "file_info_external", Op: "slack.file.info", Input: `{"channel":"` + general + `","file":"` + fakes.SlackFileExternal + `"}`},
				{Name: "file_info_not_found", Op: "slack.file.info", Input: `{"channel":"` + general + `","file":"F0NOSUCHFL"}`, WantError: "not_found"},
				{Name: "file_info_bad_id", Op: "slack.file.info", Input: `{"channel":"` + general + `","file":"https://files.slack.com/x"}`, WantError: "invalid_input"},
				{Name: "file_download_other_channel", Op: "slack.file.download", Input: `{"channel":"` + general + `","file":"` + fakes.SlackFileBudget + `","deliver":"handle"}`, WantError: "file_not_in_target"},
				{Name: "file_download_external", Op: "slack.file.download", Input: `{"channel":"` + general + `","file":"` + fakes.SlackFileExternal + `","deliver":"handle"}`, WantError: "file_external"},
				{Name: "file_download_bad_deliver", Op: "slack.file.download", Input: `{"channel":"` + general + `","file":"` + fakes.SlackFileReport + `","deliver":"path"}`, WantError: "invalid_input"},
				// Uploads (upload.go), last so the files they add don't change the goldens above.
				{Name: "file_upload", Op: "slack.file.upload", Input: `{"channel":"` + finance + `","comment":"Budget draft attached.","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`},
				{Name: "file_upload_no_file", Op: "slack.file.upload", Input: `{"channel":"` + general + `"}`, WantError: "invalid_input"},
				{Name: "file_upload_name", Op: "slack.file.upload", Input: `{"channel":"#general","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "invalid_input"},
				// Several files in one message (upload_files.go): one upload URL and step per file, one share.
				{Name: "files_upload", Op: "slack.files.upload", Input: `{"channel":"` + finance + `","comment":"Q3 charts.",` + slackFiles(3) + `}`,
					Stages: []conformance.StagedFile{
						{Name: "q3.png", Type: "image/png", Content: []byte("\x89PNG\r\n\x1a\nq3")},
						{Name: "q2.png", Type: "image/png", Content: []byte("\x89PNG\r\n\x1a\nq2")},
						{Name: "notes.txt", Type: "text/plain", Content: []byte("charts for the review\n")}}},
				{Name: "files_upload_empty_file", Op: "slack.files.upload", Input: `{"channel":"` + finance + `",` + slackFiles(2) + `}`,
					Stages:    []conformance.StagedFile{{Name: "a.txt", Type: "text/plain", Content: []byte("a")}, {Name: "empty.txt", Type: "text/plain"}},
					WantError: "invalid_input"},
			},
			Aliases: map[string]map[string][]string{"channel": {general: nil, finance: nil}},
		})
	})
	t.Run("bot", func(t *testing.T) {
		conformance.Run(t, conformance.Suite{
			Connector: slack.Connector(), Manifest: m, Backend: backend(fakes.SlackBotToken),
			Connection: kit.Connection{Label: "bot"},
			Cases: []conformance.Case{
				{Name: "bot_channel_activity", Op: "slack.channel.activity.list", Input: `{"channel":"` + general + `","since":"2026-01-01T00:00:00Z","until":"2026-01-16T00:00:00Z"}`},
				{Name: "bot_channel_list", Op: "slack.channel.list", Input: `{}`},
				{Name: "bot_channel_get_private", Op: "slack.channel.get", Input: `{"channel":"` + finance + `"}`, WantError: "not_found"},
				{Name: "bot_message_list", Op: "slack.message.list", Input: `{"channel":"` + general + `","limit":1}`},
				{Name: "bot_message_post", Op: "slack.message.post", Input: `{"channel":"` + general + `","text":"Deploy moved to 16:00.\nSee the runbook: https://example.test/runbook"}`},
				{Name: "bot_message_post_thread", Op: "slack.message.post", Input: `{"channel":"` + general + `","text":"Thanks!","thread_ts":"` + parent + `"}`},
				{Name: "bot_message_post_mass_mention", Op: "slack.message.post", Input: `{"channel":"` + general + `","text":"<!here> standup in 5 <!subteam^S0DEVS|devs>"}`},
				{Name: "bot_message_post_masked_link", Op: "slack.message.post", Input: `{"channel":"` + general + `","text":"Fixed, see <https://example.test/pr/7|the PR>"}`},
				{Name: "bot_message_post_labelled_ref", Op: "slack.message.post", Input: `{"channel":"` + general + `","text":"Moved to <#C0KELSOFIN|general>, from <!date^1768469400^{date}|today>"}`},
				{Name: "bot_message_post_dm", Op: "slack.message.post", Input: `{"channel":"D0KELSODM1","text":"hi"}`, WantError: "not_found"},
				{Name: "bot_message_post_not_member", Op: "slack.message.post", Input: `{"channel":"` + finance + `","text":"hello"}`, WantError: "not_found"},
				{Name: "bot_message_post_blank", Op: "slack.message.post", Input: `{"channel":"` + general + `","text":" \n\t "}`, WantError: "invalid_input"},
				{Name: "bot_message_post_empty", Op: "slack.message.post", Input: `{"channel":"` + general + `","text":""}`, WantError: "invalid_input"},
				{Name: "bot_message_post_name", Op: "slack.message.post", Input: `{"channel":"#general","text":"hi"}`, WantError: "invalid_input"},
				// The bot's first post above is 1768470000.000101; the fake's ts counter is per run.
				{Name: "bot_message_update", Op: "slack.message.update", Input: `{"channel":"` + general + `","ts":"` + botPost + `","text":"Deploy moved to 17:00 <!here>"}`},
				{Name: "bot_message_update_link", Op: "slack.message.update", Input: `{"channel":"` + general + `","ts":"` + botPost + `","text":"Runbook: https://example.test/runbook"}`},
				{Name: "bot_message_update_not_own", Op: "slack.message.update", Input: `{"channel":"` + general + `","ts":"` + parent + `","text":"rewritten"}`, WantError: "source_forbidden"},
				{Name: "bot_message_update_not_found", Op: "slack.message.update", Input: `{"channel":"` + general + `","ts":"1.000001","text":"x"}`, WantError: "not_found"},
				{Name: "bot_message_update_blank", Op: "slack.message.update", Input: `{"channel":"` + general + `","ts":"` + botPost + `","text":"\n "}`, WantError: "invalid_input"},
				{Name: "bot_reaction_add", Op: "slack.reaction.add", Input: `{"channel":"` + general + `","timestamp":"` + parent + `","name":"white_check_mark"}`},
				{Name: "bot_reaction_add_again", Op: "slack.reaction.add", Input: `{"channel":"` + general + `","timestamp":"` + parent + `","name":"white_check_mark"}`, WantError: "conflict"},
				{Name: "bot_reaction_add_skin_tone", Op: "slack.reaction.add", Input: `{"channel":"` + general + `","timestamp":"` + parent + `","name":"thumbsup::skin-tone-2"}`},
				{Name: "bot_reaction_add_colons", Op: "slack.reaction.add", Input: `{"channel":"` + general + `","timestamp":"` + parent + `","name":":thumbsup:"}`, WantError: "invalid_input"},
				{Name: "bot_reaction_add_not_found", Op: "slack.reaction.add", Input: `{"channel":"` + general + `","timestamp":"1.000001","name":"eyes"}`, WantError: "not_found"},
				{Name: "bot_reaction_add_not_member", Op: "slack.reaction.add", Input: `{"channel":"` + finance + `","timestamp":"1768469400.000500","name":"eyes"}`, WantError: "not_found"},
				{Name: "bot_reaction_add_short_ts", Op: "slack.reaction.add", Input: `{"channel":"` + general + `","timestamp":"1768469400.0001","name":"eyes"}`, WantError: "invalid_input"},
				{Name: "bot_message_update_short_ts", Op: "slack.message.update", Input: `{"channel":"` + general + `","ts":"1768470000.101","text":"x"}`, WantError: "invalid_input"},
				{Name: "bot_user_list", Op: "slack.user.list", Input: `{"limit":1}`},
				{Name: "bot_user_get", Op: "slack.user.get", Input: `{"user":"` + fakes.SlackBotUserID + `"}`},
				{Name: "bot_link_private", Op: "slack.link.resolve", Input: `{"link":"https://kelso-test.slack.com/archives/` + finance + `"}`, WantError: "not_found"},
				{Name: "bot_link", Op: "slack.link.resolve", Input: `{"link":"https://kelso-test.slack.com/archives/` + general + `/p1768469400000100"}`},
				{Name: "bot_auth_get", Op: "slack.auth.get", Input: `{}`},
				{Name: "bot_search_messages", Op: "slack.search.messages", Input: `{"text":"deploy"}`, WantError: "source_forbidden"},
				{Name: "bot_reaction_remove", Op: "slack.reaction.remove", Input: `{"channel":"` + general + `","timestamp":"` + parent + `","name":"white_check_mark"}`},
				// 1.8.0: ts is another name for timestamp; the call is the same, and both at once are refused.
				{Name: "bot_reaction_add_ts", Op: "slack.reaction.add", Input: `{"channel":"` + general + `","ts":"` + parent + `","name":"eyes"}`},
				{Name: "bot_reaction_add_ts_and_timestamp", Op: "slack.reaction.add", Input: `{"channel":"` + general + `","ts":"` + parent + `","timestamp":"` + parent + `","name":"eyes"}`, WantError: "invalid_input"},
				{Name: "bot_reaction_add_no_message", Op: "slack.reaction.add", Input: `{"channel":"` + general + `","name":"eyes"}`, WantError: "invalid_input"},
				{Name: "bot_reaction_remove_ts", Op: "slack.reaction.remove", Input: `{"channel":"` + general + `","ts":"` + parent + `","name":"eyes"}`},
				{Name: "bot_reaction_remove_ts_again", Op: "slack.reaction.remove", Input: `{"channel":"` + general + `","ts":"` + parent + `","name":"eyes"}`, WantError: "conflict"},
				{Name: "bot_reaction_list", Op: "slack.reaction.list", Input: `{}`, WantError: "source_forbidden"},
				{Name: "bot_dm_message_list", Op: "slack.dm.message.list", Input: `{"oldest":"1768469000.000000"}`, WantError: "source_forbidden"},
				{Name: "bot_thread_get", Op: "slack.thread.get", Input: `{"channel":"` + general + `","ts":"` + parent + `"}`},
				// The app's bot install has no im:read (slack.dm.get, 1.19.0) and no im:write (1.16.0).
				{Name: "bot_dm_get", Op: "slack.dm.get", Input: `{"user":"` + fakes.SlackUserID + `"}`, WantError: "source_forbidden"},
				{Name: "bot_dm_open", Op: "slack.dm.open", Input: `{"user":"` + fakes.SlackUserID + `"}`, WantError: "source_forbidden"},
				{Name: "bot_dm_message_post", Op: "slack.dm.message.post", Input: `{"user":"` + fakes.SlackUserID + `","text":"hi"}`, WantError: "source_forbidden"},
				{Name: "bot_conversation_mark", Op: "slack.conversation.mark", Input: `{"channel":"` + general + `","ts":"` + parent + `"}`, WantError: "source_forbidden"},
				// The bot is not in #finance: Slack hides the file (not_found), and the download never starts.
				{Name: "bot_file_info_not_member", Op: "slack.file.info", Input: `{"channel":"` + finance + `","file":"` + fakes.SlackFileBudget + `"}`, WantError: "not_found"},
				{Name: "bot_file_download_not_member", Op: "slack.file.download", Input: `{"channel":"` + finance + `","file":"` + fakes.SlackFileBudget + `"}`, WantError: "not_found"},
				// 1.23.0: pseudo-drafts. A draft is scheduled draft_days (119) ahead and listed as a draft beside the bot's
				// message scheduled for soon, which the draft ops refuse; a draft sent now is deleted and posted once.
				{Name: "bot_draft_create", Op: "slack.draft.create", Input: `{"channel":"` + general + `","text":"Draft: the deploy moves to 16:00 <!here>"}`},
				{Name: "bot_draft_create_reply", Op: "slack.draft.create", Input: `{"channel":"` + general + `","text":"Thanks, on it.","thread_ts":"` + parent + `"}`},
				{Name: "bot_draft_create_not_member", Op: "slack.draft.create", Input: `{"channel":"` + finance + `","text":"hello"}`, WantError: "not_found"},
				{Name: "bot_draft_create_blank", Op: "slack.draft.create", Input: `{"channel":"` + general + `","text":" \n "}`, WantError: "invalid_input"},
				{Name: "bot_draft_list", Op: "slack.draft.list", Input: `{}`},
				{Name: "bot_draft_list_paged", Op: "slack.draft.list", Input: `{"channel":"` + general + `","limit":1}`, Pages: 1},
				{Name: "bot_draft_get", Op: "slack.draft.get", Input: `{"channel":"` + general + `","id":"Q0KELSO0001"}`},
				{Name: "bot_draft_get_other_channel", Op: "slack.draft.get", Input: `{"channel":"C0KELSOFIN","id":"Q0KELSO0001"}`, WantError: "not_found"},
				{Name: "bot_draft_get_bad_id", Op: "slack.draft.get", Input: `{"channel":"` + general + `","id":"1768470000.000101"}`, WantError: "invalid_input"},
				{Name: "bot_draft_send_scheduled", Op: "slack.draft.send", Input: `{"channel":"` + general + `","id":"` + fakes.SlackScheduledSoon + `"}`, WantError: "invalid_input"},
				{Name: "bot_draft_delete_scheduled", Op: "slack.draft.delete", Input: `{"channel":"` + general + `","id":"` + fakes.SlackScheduledSoon + `"}`, WantError: "invalid_input"},
				{Name: "bot_draft_send", Op: "slack.draft.send", Input: `{"channel":"` + general + `","id":"Q0KELSO0001"}`},
				{Name: "bot_draft_send_again", Op: "slack.draft.send", Input: `{"channel":"` + general + `","id":"Q0KELSO0001"}`, WantError: "not_found"},
				{Name: "bot_draft_send_reply", Op: "slack.draft.send", Input: `{"channel":"` + general + `","id":"Q0KELSO0002","thread_ts":"` + parent + `"}`},
				{Name: "bot_draft_create_to_delete", Op: "slack.draft.create", Input: `{"channel":"` + general + `","text":"Never mind."}`},
				{Name: "bot_draft_delete", Op: "slack.draft.delete", Input: `{"channel":"` + general + `","id":"Q0KELSO0003"}`},
				{Name: "bot_draft_delete_again", Op: "slack.draft.delete", Input: `{"channel":"` + general + `","id":"Q0KELSO0003"}`, WantError: "not_found"},
				// Renewing (only the gateway's keeper, from its record): a copy in the same thread, the old one gone; a
				// kept draft rescheduled sooner than the record is released, left to post.
				{Name: "bot_draft_create_to_renew", Op: "slack.draft.create", Input: `{"channel":"` + general + `","text":"Renew me.","thread_ts":"` + parent + `"}`},
				{Name: "bot_draft_renew", Op: "slack.draft.renew", Input: renewRecord(general, "Q0KELSO0004", parent, "Renew me.")},
				{Name: "bot_draft_renew_again", Op: "slack.draft.renew", Input: renewRecord(general, "Q0KELSO0004", parent, "Renew me."), WantError: "not_found"},
				{Name: "bot_draft_get_renewed", Op: "slack.draft.get", Input: `{"channel":"` + general + `","id":"Q0KELSO0005"}`},
				{Name: "bot_draft_renew_scheduled", Op: "slack.draft.renew", Input: renewRecord(general, fakes.SlackScheduledSoon, "", "Soon.")},
				// Discarding (only the gateway, for a connection that ends): the renewed draft goes; one rescheduled sooner stays.
				{Name: "bot_draft_discard", Op: "slack.draft.discard", Input: renewRecord(general, "Q0KELSO0005", parent, "Renew me.")},
				{Name: "bot_draft_discard_again", Op: "slack.draft.discard", Input: renewRecord(general, "Q0KELSO0005", parent, "Renew me."), WantError: "not_found"},
				{Name: "bot_draft_discard_scheduled", Op: "slack.draft.discard", Input: renewRecord(general, fakes.SlackScheduledSoon, "", "Soon.")},
				// Uploads, last. Not a member: the bytes go up, the share is refused, and the file is never shown.
				{Name: "bot_file_upload", Op: "slack.file.upload", Input: `{"channel":"` + general + `","comment":"<!here> logs","title":"Nightly logs","thread_ts":"` + parent + `","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`},
				{Name: "bot_file_upload_not_member", Op: "slack.file.upload", Input: `{"channel":"` + finance + `","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "not_found"},
				{Name: "bot_files_upload", Op: "slack.files.upload", Input: `{"channel":"` + general + `","thread_ts":"` + parent + `",` + slackFiles(2) + `}`,
					Stages: []conformance.StagedFile{{Name: "a.log", Type: "text/plain", Content: []byte("a\n")}, {Name: "b.log", Type: "text/plain", Content: []byte("b\n")}}},
			},
		})
	})
}

// TestConformanceUserView runs the conformance kit over the user view ops with a user token that has the
// oauth_user variant's scopes: it reads #general, #finance and the account's direct conversations.
func TestConformanceUserView(t *testing.T) {
	dmTS := "1768469700.000600" // the outsider's DM, which the user and the outsider reacted to
	conformance.Run(t, conformance.Suite{
		Connector: slack.Connector(), Manifest: loadManifest(t), Backend: backend(fakes.SlackUserViewToken),
		Cases: []conformance.Case{
			{Name: "uv_channel_activity", Op: "slack.channel.activity.list", Input: `{"channel":"` + fakes.SlackDM + `","since":"2026-01-01T00:00:00Z","until":"2026-01-16T00:00:00Z"}`},
			{Name: "uv_link_dm", Op: "slack.link.resolve", Input: `{"link":"https://app.slack.com/client/T0KELSO01/` + fakes.SlackDM + `"}`},
			{Name: "uv_auth_get", Op: "slack.auth.get", Input: `{}`},
			// Files with the user's token: the metadata step and a refusal before any file step.
			{Name: "uv_file_info", Op: "slack.file.info", Input: `{"channel":"` + general + `","file":"` + fakes.SlackFileReport + `"}`},
			{Name: "uv_file_download_external", Op: "slack.file.download", Input: `{"channel":"` + general + `","file":"` + fakes.SlackFileExternal + `","deliver":"handle"}`, WantError: "file_external"},
			{Name: "uv_search_messages", Op: "slack.search.messages", Input: `{"text":"budget"}`},
			{Name: "uv_search_messages_narrowed", Op: "slack.search.messages", Input: `{"text":"Deploy","channel":"` + general + `","from":"` + fakes.SlackUserID + `","sort":"score"}`},
			{Name: "uv_search_messages_paged", Op: "slack.search.messages", Input: `{"text":"the","limit":1}`, Pages: 1},
			{Name: "uv_search_messages_dm", Op: "slack.search.messages", Input: `{"text":"review","channel":"` + fakes.SlackDM + `"}`},
			{Name: "uv_search_messages_operator", Op: "slack.search.messages", Input: `{"text":"budget in:#finance"}`, WantError: "invalid_input"},
			{Name: "uv_search_messages_exclude", Op: "slack.search.messages", Input: `{"text":"-budget"}`, WantError: "invalid_input"},
			{Name: "uv_search_messages_quoted", Op: "slack.search.messages", Input: `{"text":"\"budget draft\""}`, WantError: "invalid_input"},
			{Name: "uv_search_messages_mention", Op: "slack.search.messages", Input: `{"text":"<@U0KELSOUSR>"}`, WantError: "invalid_input"},
			{Name: "uv_search_messages_mentions", Op: "slack.search.messages", Input: `{"mentions":"` + fakes.SlackUserID + `"}`},
			{Name: "uv_search_messages_from_name", Op: "slack.search.messages", Input: `{"text":"budget","from":"@alice"}`, WantError: "invalid_input"},
			{Name: "uv_reaction_list", Op: "slack.reaction.list", Input: `{}`},
			{Name: "uv_reaction_list_other", Op: "slack.reaction.list", Input: `{"user":"` + fakes.SlackOutsiderID + `","fields":"minimal"}`},
			{Name: "uv_reaction_list_paged", Op: "slack.reaction.list", Input: `{"limit":1}`, Pages: 1},
			{Name: "uv_reaction_remove", Op: "slack.reaction.remove", Input: `{"channel":"` + fakes.SlackDM + `","timestamp":"` + dmTS + `","name":"white_check_mark"}`},
			{Name: "uv_reaction_remove_again", Op: "slack.reaction.remove", Input: `{"channel":"` + fakes.SlackDM + `","timestamp":"` + dmTS + `","name":"white_check_mark"}`, WantError: "conflict"},
			{Name: "uv_reaction_remove_colons", Op: "slack.reaction.remove", Input: `{"channel":"` + general + `","timestamp":"` + parent + `","name":":eyes:"}`, WantError: "invalid_input"},
			{Name: "uv_conversation_mark", Op: "slack.conversation.mark", Input: `{"channel":"` + fakes.SlackDM + `","ts":"1768469760.000700"}`},
			{Name: "uv_conversation_mark_channel", Op: "slack.conversation.mark", Input: `{"channel":"` + general + `","ts":"` + parent + `"}`, WantError: "source_forbidden"},
			{Name: "uv_conversation_mark_short_ts", Op: "slack.conversation.mark", Input: `{"channel":"` + fakes.SlackDM + `","ts":"1768469760.7"}`, WantError: "invalid_input"},
			{Name: "uv_conversation_mark_not_member", Op: "slack.conversation.mark", Input: `{"channel":"D0NOTMINE1","ts":"1768469760.000700"}`, WantError: "not_found"},
			{Name: "uv_dm_message_list", Op: "slack.dm.message.list", Input: `{"oldest":"1768469000.000000"}`},
			{Name: "uv_dm_message_list_paged", Op: "slack.dm.message.list", Input: `{"oldest":"1768469000.000000","limit":1}`, Pages: 1},
			{Name: "uv_dm_message_list_bad_oldest", Op: "slack.dm.message.list", Input: `{"oldest":"today"}`, WantError: "invalid_input"},
			{Name: "uv_thread_get", Op: "slack.thread.get", Input: `{"channel":"` + general + `","ts":"` + parent + `"}`},
			{Name: "uv_thread_get_oldest", Op: "slack.thread.get", Input: `{"channel":"` + general + `","ts":"` + parent + `","oldest":"1768469500.000000"}`},
			{Name: "uv_thread_get_not_found", Op: "slack.thread.get", Input: `{"channel":"` + general + `","ts":"1768469999.000001"}`, WantError: "not_found"},
			{Name: "uv_thread_get_short_ts", Op: "slack.thread.get", Input: `{"channel":"` + general + `","ts":"1768469400.0001"}`, WantError: "invalid_input"},
			{Name: "uv_channel_list_dms", Op: "slack.channel.list", Input: `{}`},
			{Name: "uv_channel_get_dm", Op: "slack.channel.get", Input: `{"channel":"` + fakes.SlackDM + `"}`},
			{Name: "uv_message_post_dm", Op: "slack.message.post", Input: `{"channel":"` + fakes.SlackDM + `","text":"done, approved"}`},
			{Name: "uv_message_update_dm", Op: "slack.message.update", Input: `{"channel":"` + fakes.SlackDM + `","ts":"1768469760.000700","text":"on it now"}`},
			{Name: "uv_reaction_add_dm", Op: "slack.reaction.add", Input: `{"channel":"` + fakes.SlackGroupDM + `","timestamp":"1768469800.000800","name":"eyes"}`},
			{Name: "uv_reaction_add_ts_dm", Op: "slack.reaction.add", Input: `{"channel":"` + fakes.SlackGroupDM + `","ts":"1768469800.000800","name":"rocket"}`},
			{Name: "uv_reaction_remove_ts_dm", Op: "slack.reaction.remove", Input: `{"channel":"` + fakes.SlackGroupDM + `","ts":"1768469800.000800","name":"rocket"}`},
			{Name: "uv_user_list", Op: "slack.user.list", Input: `{"limit":1}`},
			{Name: "uv_user_get", Op: "slack.user.get", Input: `{"user":"` + fakes.SlackOutsiderID + `"}`},
			{Name: "uv_message_list_dm", Op: "slack.message.list", Input: `{"channel":"` + fakes.SlackDM + `"}`},
			// 1.16.0: direct messages to a user. The outsider has a conversation with the user; the bot user has none
			// until slack.dm.open opens one (the fake's first is D0KELSONW1).
			{Name: "uv_dm_get", Op: "slack.dm.get", Input: `{"user":"` + fakes.SlackOutsiderID + `"}`},
			// No conversation is an answer with an empty channel, not a failure (dm.go).
			{Name: "uv_dm_get_none", Op: "slack.dm.get", Input: `{"user":"` + fakes.SlackBotUserID + `"}`},
			{Name: "uv_dm_get_unknown", Op: "slack.dm.get", Input: `{"user":"U0NOSUCHUS"}`},
			{Name: "uv_dm_get_handle", Op: "slack.dm.get", Input: `{"user":"@alice"}`, WantError: "invalid_input"},
			{Name: "uv_dm_get_channel", Op: "slack.dm.get", Input: `{"user":"` + fakes.SlackDM + `"}`, WantError: "invalid_input"},
			{Name: "uv_dm_message_post", Op: "slack.dm.message.post", Input: `{"user":"` + fakes.SlackOutsiderID + `","text":"budget draft reviewed <!here>"}`},
			{Name: "uv_dm_message_post_thread", Op: "slack.dm.message.post", Input: `{"user":"` + fakes.SlackOutsiderID + `","text":"done","thread_ts":"1768469700.000600"}`},
			{Name: "uv_dm_message_post_none", Op: "slack.dm.message.post", Input: `{"user":"` + fakes.SlackBotUserID + `","text":"hi"}`, WantError: "not_found"},
			{Name: "uv_dm_message_post_blank", Op: "slack.dm.message.post", Input: `{"user":"` + fakes.SlackOutsiderID + `","text":" \n "}`, WantError: "invalid_input"},
			{Name: "uv_dm_open", Op: "slack.dm.open", Input: `{"user":"` + fakes.SlackBotUserID + `"}`},
			{Name: "uv_dm_open_again", Op: "slack.dm.open", Input: `{"user":"` + fakes.SlackBotUserID + `"}`},
			{Name: "uv_dm_message_post_opened", Op: "slack.dm.message.post", Input: `{"user":"` + fakes.SlackBotUserID + `","text":"hi"}`},
			// The oauth_user variant asks for files:write since slack 1.17.0, so the user shares a file.
			{Name: "uv_file_upload", Op: "slack.file.upload", Input: `{"channel":"` + general + `","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`},
			{Name: "uv_files_upload", Op: "slack.files.upload", Input: `{"channel":"` + general + `",` + slackFiles(2) + `}`,
				Stages: []conformance.StagedFile{{Name: "a.txt", Type: "text/plain", Content: []byte("a\n")}, {Name: "b.txt", Type: "text/plain", Content: []byte("b\n")}}},
			// 1.23.0: a person's draft in a direct conversation; the bot's scheduled message isn't this account's.
			{Name: "uv_draft_create", Op: "slack.draft.create", Input: `{"channel":"` + fakes.SlackDM + `","text":"Draft reply: looks good to me"}`},
			{Name: "uv_draft_list", Op: "slack.draft.list", Input: `{}`},
			{Name: "uv_draft_get", Op: "slack.draft.get", Input: `{"channel":"` + fakes.SlackDM + `","id":"Q0KELSO0001"}`},
			{Name: "uv_draft_get_bots", Op: "slack.draft.get", Input: `{"channel":"` + general + `","id":"` + fakes.SlackScheduledSoon + `"}`, WantError: "not_found"},
			{Name: "uv_draft_send", Op: "slack.draft.send", Input: `{"channel":"` + fakes.SlackDM + `","id":"Q0KELSO0001"}`},
			{Name: "uv_draft_delete", Op: "slack.draft.delete", Input: `{"channel":"` + fakes.SlackDM + `","id":"Q0KELSO0001"}`, WantError: "not_found"},
			{Name: "uv_draft_renew_sent", Op: "slack.draft.renew", Input: renewRecord(fakes.SlackDM, "Q0KELSO0001", "", "Draft reply: looks good to me"), WantError: "not_found"},
			{Name: "uv_draft_discard_sent", Op: "slack.draft.discard", Input: renewRecord(fakes.SlackDM, "Q0KELSO0001", "", "Draft reply: looks good to me"), WantError: "not_found"},
		},
		Aliases: map[string]map[string][]string{"channel": {general: nil, fakes.SlackDM: nil}},
	})
}

// TestCatalog pins each op's classification in the manifest; an outward write declares public_sink, and every op
// with untrusted content is scoped to its channel.
//
// The Slack catalog: ops with their risk, effects and idempotency (a post is a risk 3
// outward at-most-once write).
func TestCatalog(t *testing.T) {
	m := loadManifest(t)
	got := map[string]string{}
	for _, o := range m.Ops {
		id := o.ID
		if o.Version > 1 {
			id = manifest.OpRef(o)
		}
		got[id] = strings.Join([]string{o.Kind, string(rune('0' + o.Risk)), "[" + strings.Join(o.Effects, ",") + "]",
			"flow[" + strings.Join(o.Flow, ",") + "]", o.Idempotency, o.Wire, strings.Join(o.Bind, ",")}, " ")
	}
	want := map[string]string{
		"slack.channel.activity.list": "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.channel.list":          "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.channel.get":           "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.message.list":          "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.message.post":          "write 3 [outward] flow[public_sink] at_most_once single channel",
		"slack.user.list":             "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.user.get":              "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.message.update":        "write 3 [outward] flow[public_sink] natural single channel,ts",
		"slack.reaction.add":          "write 2 [outward] flow[public_sink] natural single channel,timestamp",
		// A user's view.
		"slack.auth.get":          "read 1 [] flow[private_data]   ",
		"slack.link.resolve":      "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.search.messages":   "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.reaction.list":     "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.reaction.remove":   "write 2 [outward] flow[public_sink] natural single channel,timestamp",
		"slack.conversation.mark": "write 2 [] flow[] natural single channel,ts",
		"slack.dm.message.list":   "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.thread.get":        "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.file.info":         "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.file.download":     "read 1 [] flow[untrusted_content,private_data]   file_ref,name",
		// 1.16.0: direct messages to a user. The plan and rh name the conversation the read found, so nothing is bound
		// by field (the user is no member of the post's body).
		"slack.dm.get":          "read 1 [] flow[private_data]   ",
		"slack.dm.open":         "write 2 [] flow[] natural single ",
		"slack.dm.message.post": "write 3 [outward] flow[public_sink] at_most_once single ",
		// 1.17.0: uploads. The channel is a member of the share's body only: bound by the held input.
		"slack.file.upload":  "write 3 [outward] flow[public_sink] at_most_once multi channel",
		"slack.files.upload": "write 3 [outward] flow[public_sink] at_most_once multi channel",
		// 1.23.0: pseudo-drafts (draft.go). Saving one sends nothing now (write, its only effect outward); deleting
		// one is destructive like every delete; renewing one is saving its copy; sending one now is a post.
		"slack.draft.create":  "write 2 [outward] flow[public_sink] at_most_once single channel",
		"slack.draft.list":    "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.draft.get":     "read 1 [] flow[untrusted_content,private_data]   ",
		"slack.draft.delete":  "write 2 [destructive] flow[] natural multi channel",
		"slack.draft.discard": "write 2 [destructive] flow[] natural multi channel",
		"slack.draft.renew":   "write 2 [outward] flow[public_sink] at_most_once multi channel",
		"slack.draft.send":    "write 3 [outward] flow[public_sink] at_most_once multi channel",
	}
	if len(got) != len(want) {
		t.Errorf("ops = %v, want %v", got, want)
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s = %q, want %q", id, got[id], w)
		}
	}
	if m.Account == nil || m.Account.Probe.Path != "/auth.test" || m.Account.OK == nil || m.Account.OK.Pointer != "/ok" ||
		string(m.Account.OK.Equals) != "true" || !slices.Equal(m.Account.ID, manifest.Pointers{"/team_id", "/user_id"}) {
		t.Errorf("account probe = %+v, want auth.test with the ok predicate and team_id:user_id (06 Identity probe)", m.Account)
	}
	for _, o := range m.Ops {
		// An outward write puts text where others read it: the taint gate keys on public_sink (07 Taint gate).
		if slices.Contains(o.Effects, manifest.EffectOutward) && !slices.Contains(o.Flow, manifest.FlowPublicSink) {
			t.Errorf("%s: outward write without flow public_sink", o.ID)
		}
		// Every op that returns channel content says which channel it came from; users belong to no channel. A
		// download's output is kit.FileResult, which has no channel field: its channel is the call's target, bound to
		// the file by its metadata step (slack.file.info, scoped to the channel).
		if slices.Contains(o.Flow, manifest.FlowUntrustedContent) && !strings.HasPrefix(o.ID, "slack.user.") &&
			!manifest.IsDownload(o) &&
			(o.Content == nil || o.Content.Scope["channel"] == "") {
			t.Errorf("%s: untrusted content without a channel scope", o.ID)
		}
		// Every read declares its item identity (23 Taint); writes don't.
		if (o.Kind == manifest.KindRead) != (o.Identity != nil) {
			t.Errorf("%s: identity %+v", o.ID, o.Identity)
		}
	}
	if m.Partitions == nil || m.Partitions.Field != "channel" {
		t.Errorf("partitions = %+v, want channel", m.Partitions)
	}
}

// slackMethods are the Web API methods the connector may call, with the verb it uses. Slack accepts GET for its
// read methods; chat.postMessage is POST only.
var slackMethods = map[string]string{
	"/conversations.list":    "GET",
	"/conversations.info":    "GET",
	"/conversations.history": "GET",
	"/conversations.replies": "GET",
	"/chat.postMessage":      "POST",
	"/chat.update":           "POST",
	"/reactions.add":         "POST",
	"/users.list":            "GET",
	"/users.info":            "GET",
	"/auth.test":             "GET",
	"/search.messages":       "GET",
	"/reactions.list":        "GET",
	"/reactions.remove":      "POST",
	"/conversations.mark":    "POST",
	"/files.info":            "GET",
	"/conversations.open":    "POST",
	// The external upload's two Web API methods; the bytes go to the upload URL (a files host route).
	"/files.getUploadURLExternal":   "POST",
	"/files.completeUploadExternal": "POST",
	// 1.23.0: pseudo-drafts, scheduled messages
	"/chat.scheduleMessage":        "POST",
	"/chat.scheduledMessages.list": "GET",
	"/chat.deleteScheduledMessage": "POST",
}

// TestRoutes checks every declared route against the Web API methods.
//
// Every declared request is a method of Slack's API description with its documented verb; a read op only
// reads (GET).
func TestRoutes(t *testing.T) {
	m := loadManifest(t)
	for _, o := range m.Ops {
		for _, r := range o.Routes {
			if r.File || r.Upload && r.Host != "" {
				continue // an upload's bytes to Slack's upload URL (upload.go), or a download's file step on files.slack.com, not a Web API method (download_test.go, TestDownloadFirstHopOnFilesHost)
			}
			verb, ok := slackMethods[r.Path]
			if !ok {
				t.Errorf("%s: %s is not a known Web API method", o.ID, r.Path)
				continue
			}
			if r.Method != verb {
				t.Errorf("%s: %s %s, want %s", o.ID, r.Method, r.Path, verb)
			}
			// A read sends only GET: no read_post, so a read grant never carries a POST (slack.dm.get finds a
			// conversation in conversations.list, never with conversations.open, which would open one).
			if o.Kind == manifest.KindRead && (r.Method != "GET" || r.ReadPost) {
				t.Errorf("%s: a read sends only GET, not %s %s", o.ID, r.Method, r.Path)
			}
			if r.Slot != "" {
				t.Errorf("%s: %s uses slot %q; every op uses the default slot", o.ID, r.Path, r.Slot)
			}
		}
	}
}

// TestPageShape checks the output of every list op.
//
// The page shape is {items, next, complete} for every list op.
func TestPageShape(t *testing.T) {
	for _, op := range slack.Connector().Ops {
		d := op.Definition()
		if !strings.HasSuffix(d.ID, ".list") {
			continue
		}
		var s struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal(d.OutputSchema, &s); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"items", "next", "complete"} {
			if _, ok := s.Properties[k]; !ok {
				t.Errorf("%s: output has no %s", d.ID, k)
			}
		}
	}
}

// TestCatalogSnapshot keeps the committed catalog snapshot of the Slack ops (09: an unannounced breaking change
// fails the build): the current ops must not break the committed ones, and the snapshot must be current
// (KELSO_UPDATE_GOLDEN=1 rewrites it after an additive change).
func TestCatalogSnapshot(t *testing.T) {
	cur := conformance.Snapshots(slack.Connector(), loadManifest(t))
	if b, err := os.ReadFile(filepath.Join("testdata", "slack", "catalog.golden")); err == nil {
		var prev []conformance.Snapshot
		if err := json.Unmarshal(b, &prev); err != nil {
			t.Fatal(err)
		}
		for _, p := range conformance.CompareSnapshots(prev, cur) {
			t.Error(p)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	testkit.GoldenJSON(t, "slack/catalog", cur)
}

// slackFiles names n staged files (conformance.StageID).
func slackFiles(n int) string {
	refs := make([]string, n)
	for i := range n {
		refs[i] = `{"stage":"` + conformance.StageID(i) + `"}`
	}
	return `"files":[` + strings.Join(refs, ",") + `]`
}

// renewRecord is slack.draft.renew's input as the gateway records it for a draft made at the run's time: the keep
// record, never an agent's words.
func renewRecord(channel, id, thread, text string) string {
	in := map[string]string{"channel": channel, "id": id, "digest": slack.TextDigest(text),
		"posts_at": time.Unix(slack.DraftPostAt(channel, text, testkit.Epoch, slack.DefaultDraftDays), 0).UTC().Format(time.RFC3339)}
	if thread != "" {
		in["thread_ts"] = thread
	}
	b, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	return string(b)
}
