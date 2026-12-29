package telegram_test

import (
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/telegram"
)

var (
	alice      = `"chat_id":` + strconv.Itoa(fakes.TelegramAlice)
	bob        = `"chat_id":` + strconv.Itoa(fakes.TelegramBob)
	group      = `"chat_id":` + strconv.Itoa(fakes.TelegramGroup)
	supergroup = `"chat_id":` + strconv.Itoa(fakes.TelegramSupergroup)
	channel    = `"chat_id":` + strconv.Itoa(fakes.TelegramChannel)
	foreign    = `"chat_id":` + strconv.Itoa(fakes.TelegramForeign)
	editor     = `"chat_id":` + strconv.Itoa(fakes.TelegramEditorChannel)
)

// connection is the connection every test runs on.
var connection = kit.Connection{ID: "con_conformance", Label: "work", Connector: telegram.ID,
	Account: strconv.Itoa(fakes.TelegramBotID)}

// suite is the conformance suite against the Telegram fake with the test bot's token.
func suite(t *testing.T) conformance.Suite {
	return conformance.Suite{
		Connector:  telegram.Connector(),
		Manifest:   loadManifest(t),
		Connection: connection,
		Backend: func(t testing.TB) *conformance.Backend {
			env := fakes.Start(t)
			return &conformance.Backend{Client: env.Client(), Credential: fakes.TelegramBotToken}
		},
	}
}

// TestConformance runs the conformance kit (09 Conformance kit) against the Telegram fake: manifest lint, the Go ops
// against the manifest, golden cases for every op (testdata/telegram), read safety, secrets and targets.
func TestConformance(t *testing.T) {
	s := suite(t)
	s.Cases = []conformance.Case{
		{Name: "bot_get", Op: "telegram.bot.get", Input: `{}`},

		{Name: "chat_get_private", Op: "telegram.chat.get", Input: `{` + alice + `}`},
		{Name: "chat_get_supergroup", Op: "telegram.chat.get", Input: `{` + supergroup + `}`},
		{Name: "chat_get_channel", Op: "telegram.chat.get", Input: `{` + channel + `}`},
		{Name: "chat_get_not_member", Op: "telegram.chat.get", Input: `{` + foreign + `}`, WantError: "not_found"},
		{Name: "chat_get_username", Op: "telegram.chat.get", Input: `{"chat_id":"@widgets_team"}`, WantError: "invalid_input"},
		{Name: "chat_get_zero", Op: "telegram.chat.get", Input: `{"chat_id":0}`, WantError: "target_unresolved"},
		{Name: "chat_get_unknown_field", Op: "telegram.chat.get", Input: `{` + alice + `,"x":1}`, WantError: "invalid_input"},

		{Name: "admin_list", Op: "telegram.chat.admin.list", Input: `{` + supergroup + `}`},
		{Name: "admin_list_channel", Op: "telegram.chat.admin.list", Input: `{` + channel + `}`},
		{Name: "admin_list_private", Op: "telegram.chat.admin.list", Input: `{` + alice + `}`, WantError: "invalid_input"},

		{Name: "membership_supergroup", Op: "telegram.chat.membership.get", Input: `{` + supergroup + `}`},
		{Name: "membership_channel", Op: "telegram.chat.membership.get", Input: `{` + channel + `}`},
		{Name: "membership_not_member", Op: "telegram.chat.membership.get", Input: `{` + foreign + `}`, WantError: "not_found"},

		{Name: "update_list", Op: "telegram.update.list", Input: `{` + supergroup + `}`},
		{Name: "update_list_private", Op: "telegram.update.list", Input: `{` + alice + `,"limit":1}`},
		{Name: "update_list_none", Op: "telegram.update.list", Input: `{` + channel + `}`},
		{Name: "update_list_no_chat", Op: "telegram.update.list", Input: `{}`, WantError: "invalid_input"},
		{Name: "update_list_over_limit", Op: "telegram.update.list", Input: `{` + supergroup + `,"limit":101}`, WantError: "invalid_input"},

		// 1.6.0: the bot's pending membership changes (the fixtures have none: messages only, so none is listed);
		// membership_test.go scripts some.
		{Name: "bot_membership_list", Op: "telegram.bot.membership.list", Input: `{}`},
		{Name: "bot_membership_list_chat", Op: "telegram.bot.membership.list", Input: `{` + supergroup + `}`, WantError: "invalid_input"},
		{Name: "bot_membership_list_over_limit", Op: "telegram.bot.membership.list", Input: `{"limit":101}`, WantError: "invalid_input"},

		{Name: "message_send", Op: "telegram.message.send", Input: `{` + supergroup + `,"text":"The fix is deployed.\nPlease check the board, @alice_tester."}`},
		{Name: "message_send_private", Op: "telegram.message.send", Input: `{` + alice + `,"text":"Your watch is set up."}`},
		{Name: "message_send_channel", Op: "telegram.message.send", Input: `{` + channel + `,"text":"Release 1.5 is out: https://example.org/notes/1.5"}`},
		{Name: "message_send_blocked", Op: "telegram.message.send", Input: `{` + bob + `,"text":"Hello"}`, WantError: "source_forbidden"},
		{Name: "message_send_not_member", Op: "telegram.message.send", Input: `{` + foreign + `,"text":"Hello"}`, WantError: "source_forbidden"},
		{Name: "message_send_command", Op: "telegram.message.send", Input: `{` + group + `,"text":"Run /ban@admin_bot now"}`, WantError: "invalid_input"},
		{Name: "message_send_command_start", Op: "telegram.message.send", Input: `{` + group + `,"text":"/start"}`, WantError: "invalid_input"},
		{Name: "message_send_command_paren", Op: "telegram.message.send", Input: `{` + group + `,"text":"see (/help)"}`, WantError: "invalid_input"},
		{Name: "message_send_blank", Op: "telegram.message.send", Input: `{` + group + `,"text":"  \n "}`, WantError: "invalid_input"},
		{Name: "message_send_control", Op: "telegram.message.send", Input: `{` + group + `,"text":"a\u0000b"}`, WantError: "invalid_input"},
		{Name: "message_send_group", Op: "telegram.message.send", Input: `{` + group + `,"text":"Standup moved to 10:30, see 1/2 of the notes at https://example.org/a/b"}`},

		{Name: "message_reply", Op: "telegram.message.reply", Input: `{` + supergroup + `,"message_id":10,"text":"On it."}`},
		{Name: "message_reply_not_found", Op: "telegram.message.reply", Input: `{` + supergroup + `,"message_id":999,"text":"On it."}`, WantError: "not_found"},

		{Name: "message_update", Op: "telegram.message.update", Input: `{` + supergroup + `,"message_id":11,"text":"Looking into it; the runner is out of disk."}`},
		{Name: "message_update_same", Op: "telegram.message.update", Input: `{` + supergroup + `,"message_id":11,"text":"Looking into it; the runner is out of disk."}`},
		{Name: "message_update_not_own", Op: "telegram.message.update", Input: `{` + supergroup + `,"message_id":10,"text":"Rewritten."}`, WantError: "invalid_input"},
		{Name: "message_update_not_found", Op: "telegram.message.update", Input: `{` + supergroup + `,"message_id":999,"text":"Rewritten."}`, WantError: "not_found"},
		{Name: "message_update_channel_own", Op: "telegram.message.update", Input: `{` + channel + `,"message_id":30,"text":"Release 1.4 is out; 1.4.1 follows."}`},
		{Name: "message_update_channel_other", Op: "telegram.message.update", Input: `{` + channel + `,"message_id":31,"text":"Cancelled."}`, WantError: "invalid_input"},
		{Name: "message_update_editor_channel_own", Op: "telegram.message.update", Input: `{` + editor + `,"message_id":50,"text":"Office open on Monday."}`, WantError: "invalid_input"},
		{Name: "message_update_editor_channel_other", Op: "telegram.message.update", Input: `{` + editor + `,"message_id":51,"text":"Results postponed."}`, WantError: "invalid_input"},
		{Name: "message_update_command", Op: "telegram.message.update", Input: `{` + supergroup + `,"message_id":11,"text":"/stop"}`, WantError: "invalid_input"},

		{Name: "message_react", Op: "telegram.message.react", Input: `{` + supergroup + `,"message_id":10,"emoji":"👀"}`},
		{Name: "message_react_selector", Op: "telegram.message.react", Input: `{` + supergroup + `,"message_id":10,"emoji":"❤️"}`},
		{Name: "message_react_remove", Op: "telegram.message.react", Input: `{` + supergroup + `,"message_id":10}`},
		{Name: "message_react_invalid", Op: "telegram.message.react", Input: `{` + supergroup + `,"message_id":10,"emoji":"🦀"}`, WantError: "invalid_input"},
		{Name: "message_react_text", Op: "telegram.message.react", Input: `{` + supergroup + `,"message_id":10,"emoji":"+1"}`, WantError: "invalid_input"},
		{Name: "message_react_not_found", Op: "telegram.message.react", Input: `{` + supergroup + `,"message_id":999,"emoji":"👍"}`, WantError: "not_found"},

		// Files (download.go). The suite's Ctx runs no file steps, so a download that passes its metadata step
		// ends in internal (kit.ErrNoDownloader), with getFile recorded; download_test.go runs the file step.
		{Name: "file_get", Op: "telegram.file.get", Input: `{"file_id":"` + fakes.TelegramFileDoc + `"}`},
		{Name: "file_get_other_bot", Op: "telegram.file.get", Input: `{"file_id":"` + fakes.TelegramFileOther + `"}`, WantError: "invalid_input"},
		{Name: "file_get_too_big", Op: "telegram.file.get", Input: `{"file_id":"` + fakes.TelegramFileBig + `"}`, WantError: "file_too_large"},
		{Name: "file_get_bad_id", Op: "telegram.file.get", Input: `{"file_id":"a/b"}`, WantError: "invalid_input"},
		{Name: "file_download_no_downloader", Op: "telegram.file.download", Input: `{"file_id":"` + fakes.TelegramFilePhoto + `","deliver":"handle"}`, WantError: "internal"},
		{Name: "file_download_too_big", Op: "telegram.file.download", Input: `{"file_id":"` + fakes.TelegramFileBig + `"}`, WantError: "file_too_large"},

		// Uploads (upload.go), after every other case so the documents they add do not change the goldens above.
		// The suite stages DefaultStage for an upload op.
		{Name: "document_send", Op: "telegram.document.send", Input: `{` + supergroup + `,"caption":"Nightly report","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`},
		{Name: "document_send_no_caption", Op: "telegram.document.send", Input: `{` + channel + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`},
		{Name: "document_send_blocked", Op: "telegram.document.send", Input: `{` + bob + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "source_forbidden"},
		{Name: "document_send_not_member", Op: "telegram.document.send", Input: `{` + foreign + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "source_forbidden"},
		{Name: "document_send_command", Op: "telegram.document.send", Input: `{` + group + `,"caption":"/start","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "invalid_input"},
		{Name: "document_send_no_file", Op: "telegram.document.send", Input: `{` + supergroup + `}`, WantError: "invalid_input"},

		// 1.8.0: albums of several staged files (media.go).
		{Name: "media_group_photos", Op: "telegram.media.group.send", Input: `{` + supergroup + `,"caption":"Today's photos",` + groupFiles(3) + `}`,
			Stages: []conformance.StagedFile{png("one.png"), png("two.png"), {Name: "three.jpg", Type: "image/jpeg", Content: []byte("\xff\xd8\xff\xe0JFIF")}}},
		{Name: "media_group_documents", Op: "telegram.media.group.send", Input: `{` + channel + `,` + groupFiles(2) + `}`,
			Stages: []conformance.StagedFile{png("chart.png"), {Name: "report.pdf", Type: "application/pdf", Content: []byte("%PDF-1.7\n%%EOF\n")}}},
		{Name: "media_group_as_documents", Op: "telegram.media.group.send", Input: `{` + supergroup + `,"as":"document",` + groupFiles(2) + `}`,
			Stages: []conformance.StagedFile{png("one.png"), png("two.png")}},
		{Name: "media_group_as_unknown", Op: "telegram.media.group.send", Input: `{` + supergroup + `,"as":"photo",` + groupFiles(2) + `}`,
			Stages: []conformance.StagedFile{png("one.png"), png("two.png")}, WantError: "invalid_input"},
		{Name: "media_group_one_file", Op: "telegram.media.group.send", Input: `{` + supergroup + `,` + groupFiles(1) + `}`,
			Stages: []conformance.StagedFile{png("one.png")}, WantError: "invalid_input"},
		{Name: "media_group_eleven_files", Op: "telegram.media.group.send", Input: `{` + supergroup + `,` + groupFiles(11) + `}`,
			Stages: elevenPNGs(), WantError: "invalid_input"},
		{Name: "media_group_too_large", Op: "telegram.media.group.send", Input: `{` + supergroup + `,` + groupFiles(2) + `}`,
			Stages: []conformance.StagedFile{png("one.png"), {Name: "big.bin", Type: "application/octet-stream", Content: make([]byte, 50<<20+1)}}, WantError: "file_too_large"},
		{Name: "media_group_blocked", Op: "telegram.media.group.send", Input: `{` + bob + `,` + groupFiles(2) + `}`,
			Stages: []conformance.StagedFile{png("one.png"), png("two.png")}, WantError: "source_forbidden"},
	}
	s.Aliases = map[string]map[string][]string{
		"chat_id":    {"-1001000000042": {"-01001000000042"}, "501": {"+501", "0501"}},
		"message_id": {"10": {"010"}},
	}
	conformance.Run(t, s)
}

// groupFiles names n staged files (conformance.StageID).
func groupFiles(n int) string {
	refs := make([]string, n)
	for i := range n {
		refs[i] = `{"stage":"` + conformance.StageID(i) + `"}`
	}
	return `"files":[` + strings.Join(refs, ",") + `]`
}

func png(name string) conformance.StagedFile {
	return conformance.StagedFile{Name: name, Type: "image/png", Content: []byte("\x89PNG\r\n\x1a\n" + name)}
}

func elevenPNGs() []conformance.StagedFile {
	out := make([]conformance.StagedFile, 11)
	for i := range out {
		out[i] = png("p" + strconv.Itoa(i) + ".png")
	}
	return out
}
