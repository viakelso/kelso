package apps

import (
	"fmt"
	"strconv"

	"viakelso.com/kelso/conformance/fakes"
)

// The latency probe's cases: for each watch kind of the ten connectors, its arguments, and for each of its event
// types a change the fake can script (with what must exist first) whose event the probe waits for.

// probeKind is a watch kind the probe watches with every one of its event types.
type probeKind struct {
	connector string // the connection (Env.Conns)
	kind      string
	args      map[string]any
}

// probeStep is one event type of a kind and the change that makes it.
type probeStep struct {
	kind   string // the watch kind
	typ    string // the event type
	script string // the fake's change script (Env.script)
	// setup are changes made before the idle hour (items the measured change acts on); their events are drained.
	setup func(tag string) []fakes.Change
	// change is the measured change; its At is set to the probe's change time.
	change func(tag string) fakes.Change
	// byTag: the event's JSON shows the tag (in a title, a body or a text). Without it the first event of the kind
	// and type after the change time counts: every measured change is made at the same instant, so any such event
	// was caused at that instant.
	byTag bool
}

// key names a step in reports.
func (s probeStep) key() string { return s.kind + " " + s.typ }

// slackParentTS is a message of the general channel in the slack fake's fixtures; the probe replies in its thread.
const slackParentTS = "1768469400.000100"

// probeExcluded are the watch kinds of the manifests the probe doesn't watch, each with why. Every other kind of
// every manifest must be in probeKinds (TestLatencyProbeCoversEveryKind).
var probeExcluded = map[string]string{
	// The mention kinds (chat actors) are the channel kinds' poll and stream, filtered by the connector: their
	// latency is slack.message.created's and mattermost.post.created's, which the probe measures.
	"slack.message.mentioned":   "slack.message.created's poll and stream, filtered by the connector",
	"mattermost.post.mentioned": "mattermost.post.created's poll and stream, filtered by the connector",
	// The account-wide change kinds are the channel ones' events: Slack's come over the same stream alone, Mattermost's
	// with the fan-out poll of mattermost.post.mention_created, which the probe measures.
	"slack.message.account_changed":   "slack.message.changed's stream, without a channel",
	"slack.message.account_reacted":   "slack.message.reacted's stream, without a channel",
	"mattermost.post.account_changed": "mattermost.post.changed's events, by mattermost.post.mention_created's poll and stream",
	// The mail kind polls through the broker's IMAP transport, which this harness's HTTP fakes don't serve; its poll
	// and cursor are tested against a fake IMAP server in broker/internal/watch (TestMailPoll).
	"mail.message.received": "an IMAP poll; the harness serves HTTP fakes only (broker/internal/watch TestMailPoll)",
}

func probeKinds() []probeKind {
	gh := map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo}
	gl := map[string]any{"project": fakes.GitLabProject}
	return []probeKind{
		{"github", "github.issue.changed", gh},
		{"github", "github.pull.changed", gh},
		{"github", "github.notification.received", map[string]any{}},
		{"gitlab", "gitlab.issue.changed", gl},
		{"gitlab", "gitlab.mr.changed", gl},
		{"gitlab", "gitlab.note.created", gl},
		{"gitlab", "gitlab.todo.changed", map[string]any{}},
		{"google", "google.mail.message.received", map[string]any{"label": "INBOX"}},
		// A second watch of the kind: the account's sent mail (mail.sent; google 1.5.0).
		{"google", "google.mail.message.received", map[string]any{"label": "SENT"}},
		{"google", "google.calendar.event.changed", map[string]any{"calendar": "primary"}},
		{"atlassian", "atlassian.jira.issue.changed", map[string]any{"project": fakes.JiraProjectKel}},
		{"linear", "linear.issue.changed", map[string]any{"team": "ENG"}},
		{"linear", "linear.comment.created", map[string]any{"team": "ENG"}},
		{"linear", "linear.notification.received", map[string]any{}},
		{"mattermost", "mattermost.post.created", map[string]any{"channel_id": fakes.MattermostTownSquare}},
		// The account-wide kinds (chat actors): the account's direct messages, and its mentions in any channel.
		{"mattermost", "mattermost.post.dm_created", map[string]any{}},
		{"mattermost", "mattermost.post.mention_created", map[string]any{}},
		{"mattermost", "mattermost.post.changed", map[string]any{"channel_id": fakes.MattermostTownSquare}},
		{"notion", "notion.page.changed", map[string]any{}},
		{"slack", "slack.message.created", map[string]any{"channel": fakes.SlackGeneral}},
		{"slack", "slack.thread.changed", map[string]any{"channel": fakes.SlackGeneral, "ts": slackParentTS}},
		// Edits, deletions and reactions come over the stream alone.
		{"slack", "slack.message.changed", map[string]any{"channel": fakes.SlackGeneral}},
		{"slack", "slack.message.reacted", map[string]any{"channel": fakes.SlackGeneral}},
		// Direct messages need a user token: the dev stack's slack-user connection.
		{"slack-user", "slack.dm.message.created", map[string]any{}},
		// The person's mentions in any conversation (chat actors): the account's search, and the socket.
		{"slack-user", "slack.message.mention_created", map[string]any{}},
		{"telegram", "telegram.update.received", map[string]any{"chat_id": fakes.TelegramSupergroup}},
		// The bot's membership in every chat (telegram 1.6.0): account-wide, no arguments.
		{"telegram", "telegram.update.membership_changed", map[string]any{}},
	}
}

// probeSteps covers every event type of every kind in probeKinds (TestLatency fails on a type without a step).
func probeSteps() []probeStep {
	var out []probeStep
	add := func(s probeStep) { out = append(out, s) }
	none := func(string) []fakes.Change { return nil }

	// github: the widgets repository; issue 1, 2 and 4 are issues, 3 a pull request (fixtures).
	ghRepo := fakes.GitHubOrg + "/" + fakes.GitHubRepo
	gh := func(k fakes.ChangeKind, id string, data map[string]any) fakes.Change {
		return fakes.Change{Kind: k, Target: ghRepo, ID: id, Data: data}
	}
	add(probeStep{kind: "github.issue.changed", typ: "issue.created", script: "github", setup: none, byTag: true,
		change: func(t string) fakes.Change { return gh(fakes.ChangeCreate, "801", map[string]any{"title": t}) }})
	add(probeStep{kind: "github.issue.changed", typ: "issue.updated", script: "github", setup: none,
		change: func(t string) fakes.Change { return gh(fakes.ChangeComment, "1", map[string]any{"body": t}) }})
	add(probeStep{kind: "github.issue.changed", typ: "issue.closed", script: "github", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return gh(fakes.ChangeUpdate, "2", map[string]any{"state": "closed", "title": t})
		}})
	add(probeStep{kind: "github.pull.changed", typ: "pull.created", script: "github", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return gh(fakes.ChangeCreate, "802", map[string]any{"title": t, "pull": true})
		}})
	add(probeStep{kind: "github.pull.changed", typ: "pull.updated", script: "github", setup: none, byTag: true,
		change: func(t string) fakes.Change { return gh(fakes.ChangeUpdate, "3", map[string]any{"title": t}) }})
	add(probeStep{kind: "github.pull.changed", typ: "pull.merged", script: "github", byTag: true,
		setup: func(string) []fakes.Change {
			return []fakes.Change{gh(fakes.ChangeCreate, "803", map[string]any{"title": "to merge", "pull": true})}
		},
		change: func(t string) fakes.Change {
			return gh(fakes.ChangeUpdate, "803", map[string]any{"merged": true, "title": t})
		}})
	add(probeStep{kind: "github.pull.changed", typ: "pull.closed", script: "github", byTag: true,
		setup: func(string) []fakes.Change {
			return []fakes.Change{gh(fakes.ChangeCreate, "804", map[string]any{"title": "to close", "pull": true})}
		},
		change: func(t string) fakes.Change {
			return gh(fakes.ChangeUpdate, "804", map[string]any{"state": "closed", "title": t})
		}})
	add(probeStep{kind: "github.notification.received", typ: "notification.mentioned", script: "github", byTag: true,
		setup: func(t string) []fakes.Change {
			return []fakes.Change{gh(fakes.ChangeCreate, "805", map[string]any{"title": t})}
		},
		change: func(t string) fakes.Change {
			return gh(fakes.ChangeComment, "805", map[string]any{"body": "@" + fakes.GitHubLogin + " can you look? " + t})
		}})
	add(probeStep{kind: "github.notification.received", typ: "notification.review_requested", script: "github", byTag: true,
		setup: func(t string) []fakes.Change {
			return []fakes.Change{gh(fakes.ChangeCreate, "806", map[string]any{"title": t, "pull": true})}
		},
		change: func(string) fakes.Change {
			return gh(fakes.ChangeUpdate, "806", map[string]any{"review_requested": fakes.GitHubLogin})
		}})
	add(probeStep{kind: "github.notification.received", typ: "notification.updated", script: "github", setup: none, byTag: true,
		change: func(t string) fakes.Change { return gh(fakes.ChangeCreate, "807", map[string]any{"title": t}) }})

	// gitlab: project 42; issues 1 and 2, merge request 1 (fixtures).
	glp := strconv.Itoa(fakes.GitLabProject)
	gl := func(k fakes.ChangeKind, id string, data map[string]any) fakes.Change {
		return fakes.Change{Kind: k, Target: glp, ID: id, Data: data}
	}
	mr := func(d map[string]any) map[string]any { d["type"] = "merge_request"; return d }
	me := []any{fakes.GitLabUsername}
	add(probeStep{kind: "gitlab.issue.changed", typ: "issue.created", script: "gitlab", setup: none, byTag: true,
		change: func(t string) fakes.Change { return gl(fakes.ChangeCreate, "801", map[string]any{"title": t}) }})
	add(probeStep{kind: "gitlab.issue.changed", typ: "issue.updated", script: "gitlab", setup: none, byTag: true,
		change: func(t string) fakes.Change { return gl(fakes.ChangeUpdate, "1", map[string]any{"title": t}) }})
	add(probeStep{kind: "gitlab.issue.changed", typ: "issue.closed", script: "gitlab", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return gl(fakes.ChangeUpdate, "2", map[string]any{"state": "closed", "title": t})
		}})
	add(probeStep{kind: "gitlab.mr.changed", typ: "pull.created", script: "gitlab", setup: none, byTag: true,
		change: func(t string) fakes.Change { return gl(fakes.ChangeCreate, "802", mr(map[string]any{"title": t})) }})
	add(probeStep{kind: "gitlab.mr.changed", typ: "pull.updated", script: "gitlab", setup: none, byTag: true,
		change: func(t string) fakes.Change { return gl(fakes.ChangeUpdate, "1", mr(map[string]any{"title": t})) }})
	add(probeStep{kind: "gitlab.mr.changed", typ: "pull.closed", script: "gitlab", byTag: true,
		setup: func(string) []fakes.Change {
			return []fakes.Change{gl(fakes.ChangeCreate, "803", mr(map[string]any{"title": "to close"}))}
		},
		change: func(t string) fakes.Change {
			return gl(fakes.ChangeUpdate, "803", mr(map[string]any{"state": "closed", "title": t}))
		}})
	add(probeStep{kind: "gitlab.mr.changed", typ: "pull.merged", script: "gitlab", byTag: true,
		setup: func(string) []fakes.Change {
			return []fakes.Change{gl(fakes.ChangeCreate, "804", mr(map[string]any{"title": "to merge"}))}
		},
		change: func(t string) fakes.Change {
			return gl(fakes.ChangeUpdate, "804", mr(map[string]any{"state": "merged", "title": t}))
		}})
	add(probeStep{kind: "gitlab.note.created", typ: "issue.commented", script: "gitlab", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return gl(fakes.ChangeComment, "2", map[string]any{"body": t, "author": "alice-dev"})
		}})
	add(probeStep{kind: "gitlab.note.created", typ: "pull.commented", script: "gitlab", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return gl(fakes.ChangeComment, "1", mr(map[string]any{"body": t, "author": "alice-dev"}))
		}})
	add(probeStep{kind: "gitlab.todo.changed", typ: "notification.review_requested", script: "gitlab", setup: none,
		change: func(t string) fakes.Change {
			return gl(fakes.ChangeCreate, "805", mr(map[string]any{"title": t, "reviewers": me}))
		}})
	add(probeStep{kind: "gitlab.todo.changed", typ: "notification.mentioned", script: "gitlab", setup: none,
		change: func(t string) fakes.Change {
			return gl(fakes.ChangeComment, "1", map[string]any{"body": "@" + fakes.GitLabUsername + " can you look? " + t,
				"author": "alice-dev"})
		}})
	add(probeStep{kind: "gitlab.todo.changed", typ: "notification.updated", script: "gitlab",
		setup: func(string) []fakes.Change {
			return []fakes.Change{gl(fakes.ChangeCreate, "806", map[string]any{"title": "to assign"})}
		},
		change: func(t string) fakes.Change {
			return gl(fakes.ChangeUpdate, "806", map[string]any{"assignees": me, "title": t})
		}})

	// google: the inbox and the primary calendar.
	add(probeStep{kind: "google.mail.message.received", typ: "mail.received", script: "gmail", setup: none,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: "INBOX", ID: "m9probe01",
				Data: map[string]any{"from": "Ann <ann@example.com>", "subject": t, "body": "Hello from the probe."}}
		}})
	// Mail events carry no subject text (the default data rules hold it back), so both mail steps match by type.
	add(probeStep{kind: "google.mail.message.received", typ: "mail.sent", script: "gmail", setup: none,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: "SENT", ID: "m9probe02",
				Data: map[string]any{"from": fakes.GmailAddress, "subject": t, "body": "Sent from the probe.",
					"labels": []string{"SENT"}}}
		}})
	add(probeStep{kind: "google.calendar.event.changed", typ: "calendar.event.created", script: "calendar", setup: none,
		byTag: true, change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeCreate, Target: "primary", ID: "evprobe01", Data: map[string]any{"summary": t}}
		}})
	add(probeStep{kind: "google.calendar.event.changed", typ: "calendar.event.updated", script: "calendar", setup: none,
		byTag: true, change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeUpdate, Target: "primary", ID: fakes.CalendarStandup,
				Data: map[string]any{"summary": t}}
		}})
	add(probeStep{kind: "google.calendar.event.changed", typ: "calendar.event.cancelled", script: "calendar", setup: none,
		change: func(string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeDelete, Target: "primary", ID: fakes.CalendarHoliday}
		}})

	// jira: project KEL; KEL-1 in progress, KEL-2 to do, KEL-3 done, KEL-4 (fixtures).
	jr := func(k fakes.ChangeKind, id string, data map[string]any) fakes.Change {
		return fakes.Change{Kind: k, Target: "KEL", ID: id, Data: data}
	}
	add(probeStep{kind: "atlassian.jira.issue.changed", typ: "issue.created", script: "jira", setup: none, byTag: true,
		change: func(t string) fakes.Change { return jr(fakes.ChangeCreate, "KEL-801", map[string]any{"summary": t}) }})
	add(probeStep{kind: "atlassian.jira.issue.changed", typ: "issue.updated", script: "jira", setup: none, byTag: true,
		change: func(t string) fakes.Change { return jr(fakes.ChangeUpdate, "KEL-1", map[string]any{"summary": t}) }})
	add(probeStep{kind: "atlassian.jira.issue.changed", typ: "issue.closed", script: "jira", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return jr(fakes.ChangeUpdate, "KEL-2", map[string]any{"status": "Done", "summary": t})
		}})
	add(probeStep{kind: "atlassian.jira.issue.changed", typ: "issue.reopened", script: "jira", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return jr(fakes.ChangeUpdate, "KEL-3", map[string]any{"status": "To Do", "summary": t})
		}})
	add(probeStep{kind: "atlassian.jira.issue.changed", typ: "issue.commented", script: "jira", setup: none,
		change: func(t string) fakes.Change { return jr(fakes.ChangeComment, "KEL-4", map[string]any{"body": t}) }})

	// linear: team ENG; ENG-1 to ENG-3 (fixtures); the credential's user is Alice.
	ln := func(k fakes.ChangeKind, id string, data map[string]any) fakes.Change {
		return fakes.Change{Kind: k, Target: "ENG", ID: id, Data: data}
	}
	add(probeStep{kind: "linear.issue.changed", typ: "issue.created", script: "linear", setup: none, byTag: true,
		change: func(t string) fakes.Change { return ln(fakes.ChangeCreate, "probenew", map[string]any{"title": t}) }})
	add(probeStep{kind: "linear.issue.changed", typ: "issue.updated", script: "linear", setup: none, byTag: true,
		change: func(t string) fakes.Change { return ln(fakes.ChangeUpdate, "ENG-1", map[string]any{"title": t}) }})
	add(probeStep{kind: "linear.issue.changed", typ: "issue.closed", script: "linear", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return ln(fakes.ChangeUpdate, "ENG-2", map[string]any{"state": "completed", "title": t})
		}})
	add(probeStep{kind: "linear.issue.changed", typ: "issue.reopened", script: "linear", byTag: true,
		setup: func(string) []fakes.Change {
			return []fakes.Change{ln(fakes.ChangeUpdate, "ENG-3", map[string]any{"state": "completed"})}
		},
		change: func(t string) fakes.Change {
			return ln(fakes.ChangeUpdate, "ENG-3", map[string]any{"state": "started", "title": t})
		}})
	add(probeStep{kind: "linear.issue.changed", typ: "issue.deleted", script: "linear",
		setup: func(t string) []fakes.Change {
			return []fakes.Change{ln(fakes.ChangeCreate, "probedel", map[string]any{"title": t})}
		},
		change: func(string) fakes.Change { return ln(fakes.ChangeDelete, "probedel", nil) }})
	add(probeStep{kind: "linear.comment.created", typ: "issue.commented", script: "linear", setup: none, byTag: true,
		change: func(t string) fakes.Change { return ln(fakes.ChangeComment, "ENG-1", map[string]any{"body": t}) }})
	add(probeStep{kind: "linear.notification.received", typ: "notification.mentioned", script: "linear", setup: none,
		change: func(t string) fakes.Change {
			return ln(fakes.ChangeComment, "ENG-2", map[string]any{"body": "@alice can you take this? " + t})
		}})
	add(probeStep{kind: "linear.notification.received", typ: "notification.updated", script: "linear",
		setup: func(string) []fakes.Change {
			return []fakes.Change{ln(fakes.ChangeCreate, "probeasg", map[string]any{"title": "to assign"})}
		},
		change: func(string) fakes.Change {
			return ln(fakes.ChangeUpdate, "probeasg", map[string]any{"assignee": fakes.LinearAlice})
		}})

	// mattermost: town square; notion: the tasks database; slack: general; telegram: the supergroup, where message
	// 10 is Alice's and 11 the bot's (fixtures).
	add(probeStep{kind: "mattermost.post.created", typ: "message.created", script: "mattermost", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare, Data: map[string]any{"message": t}}
		}})
	add(probeStep{kind: "mattermost.post.dm_created", typ: "message.created", script: "mattermost", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.MattermostDirect, Data: map[string]any{"message": t}}
		}})
	add(probeStep{kind: "mattermost.post.mention_created", typ: "message.created", script: "mattermost", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.MattermostPrivate,
				Data: map[string]any{"message": "@" + fakes.MattermostUsername + " " + t}}
		}})
	add(probeStep{kind: "mattermost.post.changed", typ: "message.edited", script: "mattermost", byTag: true,
		setup: func(string) []fakes.Change {
			return []fakes.Change{{Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare, ID: "kelsopost00000000000000801", Data: map[string]any{"message": "to change"}}}
		},
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeUpdate, Target: fakes.MattermostTownSquare, ID: "kelsopost00000000000000801", Data: map[string]any{"message": t}}
		}})
	add(probeStep{kind: "mattermost.post.changed", typ: "message.deleted", script: "mattermost",
		setup: func(string) []fakes.Change {
			return []fakes.Change{{Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare, ID: "kelsopost00000000000000802", Data: map[string]any{"message": "to change"}}}
		},
		change: func(string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeDelete, Target: fakes.MattermostTownSquare, ID: "kelsopost00000000000000802"}
		}})
	add(probeStep{kind: "mattermost.post.changed", typ: "message.reacted", script: "mattermost",
		setup: func(string) []fakes.Change {
			return []fakes.Change{{Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare, ID: "kelsopost00000000000000803", Data: map[string]any{"message": "to change"}}}
		},
		change: func(string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeReact, Target: fakes.MattermostTownSquare, ID: "kelsopost00000000000000803", Data: map[string]any{"emoji": "tada"}}
		}})
	add(probeStep{kind: "notion.page.changed", typ: "page.created", script: "notion", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeCreate, Target: fakes.NotionDBTasks, ID: "probe", Data: map[string]any{"title": t}}
		}})
	add(probeStep{kind: "notion.page.changed", typ: "page.updated", script: "notion", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeUpdate, Target: fakes.NotionDBTasks, ID: fakes.NotionTask1,
				Data: map[string]any{"title": t}}
		}})
	add(probeStep{kind: "slack.message.created", typ: "message.created", script: "slack", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": t}}
		}})
	add(probeStep{kind: "slack.thread.changed", typ: "message.created", script: "slack", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeComment, Target: fakes.SlackGeneral, ID: slackParentTS,
				Data: map[string]any{"text": t}}
		}})
	add(probeStep{kind: "slack.message.changed", typ: "message.edited", script: "slack", byTag: true,
		setup: func(string) []fakes.Change {
			return []fakes.Change{{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, ID: "1768469400.000801", Data: map[string]any{"text": "to change"}}}
		},
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeUpdate, Target: fakes.SlackGeneral, ID: "1768469400.000801", Data: map[string]any{"text": t}}
		}})
	add(probeStep{kind: "slack.message.changed", typ: "message.deleted", script: "slack",
		setup: func(string) []fakes.Change {
			return []fakes.Change{{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, ID: "1768469400.000802", Data: map[string]any{"text": "to change"}}}
		},
		change: func(string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeDelete, Target: fakes.SlackGeneral, ID: "1768469400.000802"}
		}})
	add(probeStep{kind: "slack.message.reacted", typ: "message.reacted", script: "slack",
		setup: func(string) []fakes.Change {
			return []fakes.Change{{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, ID: "1768469400.000803", Data: map[string]any{"text": "to change"}}}
		},
		change: func(string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeReact, Target: fakes.SlackGeneral, ID: "1768469400.000803", Data: map[string]any{"emoji": "tada"}}
		}})
	add(probeStep{kind: "slack.dm.message.created", typ: "message.created", script: "slack", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.SlackDM,
				Data: map[string]any{"text": t, "user": fakes.SlackOutsiderID}}
		}})
	add(probeStep{kind: "slack.message.mention_created", typ: "message.created", script: "slack", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral,
				Data: map[string]any{"text": "<@" + fakes.SlackUserID + "> " + t, "user": fakes.SlackOutsiderID}}
		}})
	sg := strconv.FormatInt(fakes.TelegramSupergroup, 10)
	add(probeStep{kind: "telegram.update.received", typ: "message.created", script: "telegram", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: sg, Data: map[string]any{"text": t, "from": fakes.TelegramCarol}}
		}})
	add(probeStep{kind: "telegram.update.received", typ: "message.edited", script: "telegram", setup: none, byTag: true,
		change: func(t string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeUpdate, Target: sg, ID: "10", Data: map[string]any{"text": t}}
		}})
	add(probeStep{kind: "telegram.update.received", typ: "message.reacted", script: "telegram", setup: none,
		change: func(string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeUpdate, Target: sg, ID: "11",
				Data: map[string]any{"reaction": "👍", "from": fakes.TelegramCarol}}
		}})
	// The bot added to the supergroup it is not in, by Carol: the change carries no text to tag, so the first
	// membership.changed event after the change time counts.
	foreign := strconv.FormatInt(fakes.TelegramForeign, 10)
	add(probeStep{kind: "telegram.update.membership_changed", typ: "membership.changed", script: "telegram", setup: none,
		change: func(string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeUpdate, Target: foreign, Data: map[string]any{"bot_status": "member", "from": fakes.TelegramCarol}}
		}})
	for i := range out {
		if out[i].setup == nil {
			out[i].setup = none
		}
	}
	return out
}

// probeTag is a step's tag: unique, and plain words a data rule leaves alone.
func probeTag(i int) string { return fmt.Sprintf("probe%03dtag", i) }
