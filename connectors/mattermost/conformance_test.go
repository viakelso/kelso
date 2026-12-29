package mattermost_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
)

// Fixture ids as JSON members.
const (
	square   = `"channel_id":"` + fakes.MattermostTownSquare + `"`
	private  = `"channel_id":"` + fakes.MattermostPrivate + `"`
	offTopic = `"channel_id":"` + fakes.MattermostOffTopic + `"`
	secret   = `"channel_id":"` + fakes.MattermostSecret + `"`
	root     = `"post_id":"` + fakes.MattermostPostRoot + `"`
	reply    = `"post_id":"` + fakes.MattermostPostReply + `"`
	own      = `"post_id":"` + fakes.MattermostPostOwn + `"`
	unknown  = "kelsochan00000000000000099"
)

// connection is the connection every test runs on: the fake server, with the token's user as its pinned account.
var connection = kit.Connection{ID: "con_conformance", Label: "work", Connector: mattermost.ID,
	Config: map[string]string{"host": fakes.HostMattermost}, Account: fakes.MattermostUserID}

// suite is the conformance suite against the Mattermost fake with the user's token (a system admin).
func suite(t *testing.T) conformance.Suite {
	return conformance.Suite{
		Connector:  mattermost.Connector(),
		Manifest:   loadManifest(t),
		Connection: connection,
		Backend: func(t testing.TB) *conformance.Backend {
			env := fakes.Start(t)
			return &conformance.Backend{Client: env.Client(), Credential: fakes.MattermostToken}
		},
	}
}

// TestConformance runs the conformance kit (09 Conformance kit) against the Mattermost fake: manifest lint, the Go
// ops against the manifest, golden cases for every op (testdata/mattermost), read safety, secrets and targets.
func TestConformance(t *testing.T) {
	s := suite(t)
	s.Cases = []conformance.Case{
		{Name: "user_get", Op: "mattermost.user.get", Input: `{}`},

		{Name: "team_list", Op: "mattermost.team.list", Input: `{}`},
		{Name: "team_list_minimal", Op: "mattermost.team.list", Input: `{"fields":"minimal"}`},

		{Name: "channel_list", Op: "mattermost.channel.list", Input: `{"team_id":"` + fakes.MattermostTeamID + `"}`},
		{Name: "channel_list_full", Op: "mattermost.channel.list", Input: `{"team_id":"` + fakes.MattermostTeamID + `","fields":"full"}`},
		{Name: "channel_list_other_team", Op: "mattermost.channel.list", Input: `{"team_id":"` + fakes.MattermostOtherTeamID + `"}`, WantError: "source_forbidden"},
		{Name: "channel_list_name", Op: "mattermost.channel.list", Input: `{"team_id":"kelso-test"}`, WantError: "invalid_input"},
		{Name: "channel_get", Op: "mattermost.channel.get", Input: `{` + square + `,"fields":"full"}`},
		{Name: "channel_get_private", Op: "mattermost.channel.get", Input: `{` + private + `}`},
		// A public channel of the user's team is readable without joining it (read_public_channel); a private one
		// isn't.
		{Name: "channel_get_public_not_member", Op: "mattermost.channel.get", Input: `{` + offTopic + `}`},
		{Name: "channel_get_not_member", Op: "mattermost.channel.get", Input: `{` + secret + `}`, WantError: "source_forbidden"},
		{Name: "channel_get_unknown", Op: "mattermost.channel.get", Input: `{"channel_id":"` + unknown + `"}`, WantError: "not_found"},
		{Name: "channel_get_upper_case", Op: "mattermost.channel.get", Input: `{"channel_id":"KELSOCHAN00000000000000001"}`, WantError: "invalid_input"},
		{Name: "channel_get_name", Op: "mattermost.channel.get", Input: `{"channel_id":"town-square"}`, WantError: "invalid_input"},

		{Name: "post_list", Op: "mattermost.post.list", Input: `{` + square + `}`},
		{Name: "post_list_paged", Op: "mattermost.post.list", Input: `{` + square + `,"limit":2,"fields":"minimal"}`, Pages: 2},
		{Name: "post_list_full", Op: "mattermost.post.list", Input: `{` + private + `,"fields":"full"}`},
		{Name: "post_list_public_not_member", Op: "mattermost.post.list", Input: `{` + offTopic + `}`},
		{Name: "post_list_not_member", Op: "mattermost.post.list", Input: `{` + secret + `}`, WantError: "source_forbidden"},
		{Name: "post_get", Op: "mattermost.post.get", Input: `{` + square + `,` + root + `}`},
		{Name: "post_get_injection", Op: "mattermost.post.get", Input: `{` + square + `,"post_id":"` + fakes.MattermostPostInjection + `","fields":"full"}`},
		// A post id of another channel than the one named is not found, so a rule on a channel can't be bypassed.
		{Name: "post_get_other_channel", Op: "mattermost.post.get", Input: `{` + private + `,` + root + `}`, WantError: "not_found"},
		{Name: "post_get_deleted", Op: "mattermost.post.get", Input: `{` + square + `,"post_id":"` + fakes.MattermostPostDeleted + `"}`, WantError: "not_found"},
		{Name: "post_get_public_not_member", Op: "mattermost.post.get", Input: `{` + offTopic + `,"post_id":"` + fakes.MattermostPostOffTopic + `"}`},
		{Name: "post_get_not_member", Op: "mattermost.post.get", Input: `{` + secret + `,"post_id":"` + fakes.MattermostPostSecret + `"}`, WantError: "source_forbidden"},
		{Name: "thread_get", Op: "mattermost.thread.get", Input: `{` + square + `,` + reply + `}`},
		{Name: "thread_get_root", Op: "mattermost.thread.get", Input: `{` + square + `,` + root + `,"fields":"minimal"}`},
		// Account-wide reads (chat actors): direct and group messages, or every channel of every team, newest first.
		{Name: "account_post_list", Op: "mattermost.account.post.list", Input: `{"since":"0"}`},
		{Name: "account_post_list_all", Op: "mattermost.account.post.list", Input: `{"since":"0","channels":"all","limit":2,"fields":"minimal"}`, Pages: 2},
		{Name: "account_post_list_bad_since", Op: "mattermost.account.post.list", Input: `{"since":"yesterday"}`, WantError: "invalid_input"},
		{Name: "thread_get_other_channel", Op: "mattermost.thread.get", Input: `{` + private + `,` + reply + `}`, WantError: "not_found"},

		{Name: "post_create", Op: "mattermost.post.create", Input: `{` + square + `,"message":"Release notes are up.\nSee the wiki."}`},
		{Name: "post_create_channel_mention", Op: "mattermost.post.create", Input: `{` + private + `,"message":"@Channel the deploy starts at 10:00"}`},
		{Name: "post_create_slash", Op: "mattermost.post.create", Input: `{` + square + `,"message":"/away is a command, posted as text"}`},
		{Name: "post_create_blank", Op: "mattermost.post.create", Input: `{` + square + `,"message":"   \n"}`, WantError: "invalid_input"},
		// Posting needs membership, even in a public channel the user can read.
		{Name: "post_create_not_member", Op: "mattermost.post.create", Input: `{` + offTopic + `,"message":"hello"}`, WantError: "source_forbidden"},
		{Name: "post_create_name", Op: "mattermost.post.create", Input: `{"channel_id":"town-square","message":"hello"}`, WantError: "invalid_input"},
		{Name: "post_reply", Op: "mattermost.post.reply", Input: `{` + square + `,"root_id":"` + fakes.MattermostPostRoot + `","message":"Looking into the search page."}`},
		{Name: "post_reply_to_reply", Op: "mattermost.post.reply", Input: `{` + square + `,"root_id":"` + fakes.MattermostPostReply + `","message":"x"}`, WantError: "invalid_input"},
		{Name: "post_reply_other_channel", Op: "mattermost.post.reply", Input: `{` + private + `,"root_id":"` + fakes.MattermostPostRoot + `","message":"x"}`, WantError: "invalid_input"},
		{Name: "post_update", Op: "mattermost.post.update", Input: `{` + square + `,` + own + `,"message":"Standup moved to 10:30."}`},
		// The token's user is a system admin, whom the server lets edit anyone's post: the op refuses before the PUT.
		{Name: "post_update_not_own", Op: "mattermost.post.update", Input: `{` + square + `,` + root + `,"message":"rewritten"}`, WantError: "source_forbidden"},
		{Name: "post_update_system", Op: "mattermost.post.update", Input: `{` + square + `,"post_id":"` + fakes.MattermostPostJoin + `","message":"x"}`, WantError: "source_forbidden"},
		{Name: "post_update_other_channel", Op: "mattermost.post.update", Input: `{` + private + `,` + own + `,"message":"x"}`, WantError: "not_found"},
		{Name: "post_react", Op: "mattermost.post.react", Input: `{` + square + `,` + root + `,"emoji_name":"thumbsup"}`},
		{Name: "post_react_again", Op: "mattermost.post.react", Input: `{` + square + `,` + root + `,"emoji_name":"thumbsup"}`},
		{Name: "post_react_plus_one", Op: "mattermost.post.react", Input: `{` + square + `,` + reply + `,"emoji_name":"+1"}`},
		{Name: "post_react_colons", Op: "mattermost.post.react", Input: `{` + square + `,` + root + `,"emoji_name":":thumbsup:"}`, WantError: "invalid_input"},
		{Name: "post_react_other_channel", Op: "mattermost.post.react", Input: `{` + private + `,` + root + `,"emoji_name":"eyes"}`, WantError: "not_found"},

		// Direct messages to a user (1.7.0): the other user has a direct channel with the token's user; the bot has
		// none until mattermost.dm.open opens one.
		{Name: "dm_get", Op: "mattermost.dm.get", Input: `{"user_id":"` + fakes.MattermostOtherUserID + `"}`},
		{Name: "dm_get_none", Op: "mattermost.dm.get", Input: `{"user_id":"` + fakes.MattermostBotUserID + `"}`}, // an empty channel_id
		{Name: "dm_get_self", Op: "mattermost.dm.get", Input: `{"user_id":"` + fakes.MattermostUserID + `"}`, WantError: "invalid_input"},
		{Name: "dm_get_username", Op: "mattermost.dm.get", Input: `{"user_id":"kelso-mm-other"}`, WantError: "invalid_input"},
		{Name: "dm_post_create", Op: "mattermost.dm.post.create", Input: `{"user_id":"` + fakes.MattermostOtherUserID + `","message":"The review is done."}`},
		{Name: "dm_post_create_none", Op: "mattermost.dm.post.create", Input: `{"user_id":"` + fakes.MattermostBotUserID + `","message":"hi"}`, WantError: "not_found"},
		{Name: "dm_post_create_blank", Op: "mattermost.dm.post.create", Input: `{"user_id":"` + fakes.MattermostOtherUserID + `","message":"  "}`, WantError: "invalid_input"},
		{Name: "dm_open", Op: "mattermost.dm.open", Input: `{"user_id":"` + fakes.MattermostBotUserID + `"}`},
		{Name: "dm_open_existing", Op: "mattermost.dm.open", Input: `{"user_id":"` + fakes.MattermostOtherUserID + `"}`},
		{Name: "dm_open_unknown", Op: "mattermost.dm.open", Input: `{"user_id":"` + unknown + `"}`, WantError: "invalid_input"},
		{Name: "dm_post_create_opened", Op: "mattermost.dm.post.create", Input: `{"user_id":"` + fakes.MattermostBotUserID + `","message":"hi"}`},

		// Users by id (1.9.0): names for the ids posts and channels carry. An id of no user is named in missing.
		{Name: "user_list", Op: "mattermost.user.list", Input: `{"ids":["` + fakes.MattermostOtherUserID + `","` + fakes.MattermostBotUserID + `","` + unknown + `"]}`},
		{Name: "user_list_self", Op: "mattermost.user.list", Input: `{"ids":["` + fakes.MattermostUserID + `"]}`},
		{Name: "user_list_username", Op: "mattermost.user.list", Input: `{"ids":["kelso-mm-other"]}`, WantError: "invalid_input"},
		{Name: "user_list_empty", Op: "mattermost.user.list", Input: `{"ids":[]}`, WantError: "invalid_input"},
		{Name: "user_list_over_limit", Op: "mattermost.user.list", Input: `{"ids":[` + strings.TrimSuffix(strings.Repeat(`"`+fakes.MattermostOtherUserID+`",`, 101), ",") + `]}`, WantError: "invalid_input"},
		{Name: "user_list_repeated", Op: "mattermost.user.list", Input: `{"ids":["` + fakes.MattermostOtherUserID + `","` + fakes.MattermostOtherUserID + `"]}`},

		// Files (download.go). The suite's Ctx runs no file steps, so a download that passes its metadata step
		// ends in internal (kit.ErrNoDownloader), with the metadata step's request recorded; download_test.go runs
		// the file step with the conformance kit's FileCtx.
		{Name: "file_info", Op: "mattermost.file.info", Input: `{` + square + `,"file_id":"` + fakes.MattermostFileNotes + `"}`},
		{Name: "file_info_other_channel", Op: "mattermost.file.info", Input: `{` + square + `,"file_id":"` + fakes.MattermostFileOther + `"}`, WantError: "file_not_in_target"},
		{Name: "file_info_not_member", Op: "mattermost.file.info", Input: `{` + secret + `,"file_id":"` + fakes.MattermostFileSecret + `"}`, WantError: "source_forbidden"},
		{Name: "file_info_deleted", Op: "mattermost.file.info", Input: `{` + square + `,"file_id":"` + fakes.MattermostFileDeleted + `"}`, WantError: "not_found"},
		{Name: "file_download_no_downloader", Op: "mattermost.file.download", Input: `{` + square + `,"file_id":"` + fakes.MattermostFileNotes + `","deliver":"handle"}`, WantError: "internal"},
		{Name: "file_download_other_channel", Op: "mattermost.file.download", Input: `{` + square + `,"file_id":"` + fakes.MattermostFileOther + `"}`, WantError: "file_not_in_target"},
		{Name: "file_download_bad_deliver", Op: "mattermost.file.download", Input: `{` + square + `,"file_id":"` + fakes.MattermostFileNotes + `","deliver":"path"}`, WantError: "invalid_input"},

		// Uploads (upload.go), after every other case so the files and posts they add don't change the goldens
		// above. The suite stages DefaultStage for an upload op.
		{Name: "file_upload", Op: "mattermost.file.upload", Input: `{` + square + `,"message":"Nightly report attached.","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`},
		{Name: "file_upload_reply", Op: "mattermost.file.upload", Input: `{` + square + `,"root_id":"` + fakes.MattermostPostRoot + `","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`},
		{Name: "file_upload_private", Op: "mattermost.file.upload", Input: `{` + private + `,"message":"@all the logs","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`},
		{Name: "file_upload_not_member", Op: "mattermost.file.upload", Input: `{` + offTopic + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "source_forbidden"},
		{Name: "file_upload_bad_root", Op: "mattermost.file.upload", Input: `{` + square + `,"root_id":"nope","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "invalid_input"},
		// A reply as the root: the file is uploaded, then the post is refused; the file stays unattached.
		{Name: "file_upload_root_is_reply", Op: "mattermost.file.upload", Input: `{` + square + `,"root_id":"` + fakes.MattermostPostReply + `","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "invalid_input"},
		{Name: "file_upload_no_file", Op: "mattermost.file.upload", Input: `{` + square + `}`, WantError: "invalid_input"},
	}
	s.Aliases = map[string]map[string][]string{
		"channel_id": {fakes.MattermostTownSquare: nil},
		"file_id":    {fakes.MattermostFileNotes: nil},
		"post_id":    {fakes.MattermostPostRoot: nil},
		"team_id":    {fakes.MattermostTeamID: nil},
		"root_id":    {fakes.MattermostPostRoot: nil},
		"user_id":    {fakes.MattermostOtherUserID: nil},
	}
	conformance.Run(t, s)
}
