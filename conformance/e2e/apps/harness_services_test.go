package apps

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/e2e/exampleapp"
	"viakelso.com/kelso/conformance/fakes"
)

// Service is one of the ten services as the app watches it: its connection, a watch kind with
// arguments the fake knows, and a change the test can script at the fake, whose event carries a tag the test
// chooses in its item.
type Service struct {
	Name      string // github, slack, gmail, calendar, jira, gitlab, linear, mattermost, telegram, notion
	Connector string // the connection's connector id (gmail and calendar are both google)
	Script    string // the fake's change script (stack.ControlServices, and notion)
	Kind      string
	Args      map[string]any
	Events    []string // every event type of the kind
	// Push is how the source learns of a change without waiting for a poll: "stream" (WebSocket or socket mode),
	// "long-poll" (the request waits), or "" (polled within the cap).
	Push string
	// Class is the latency class of the scripted change's event (latency-classes.json).
	Class string
	// Type is the event type the scripted change produces.
	Type string
	// change returns a change at at whose item carries tag; n makes ids unique.
	change func(at time.Time, n int, tag string) fakes.Change
}

// Change returns the service's scripted change at at, its item carrying tag.
func (s Service) Change(at time.Time, n int, tag string) fakes.Change { return s.change(at, n, tag) }

// Matches reports whether e is the event of the scripted change c: of the service's kind and type, and naming the
// change's tag in its item, or (for an item that shows no text, such as a mail history record) the change's id.
func (s Service) Matches(c fakes.Change, tag string) func(exampleapp.Event) bool {
	return func(e exampleapp.Event) bool {
		if e.Source == nil || e.Source.Kind != s.Kind || e.Type != s.Type {
			return false
		}
		return exampleapp.Contains(tag)(e) || c.ID != "" && e.SubjectID() == c.ID
	}
}

// Services returns the ten services.
func Services() []Service {
	return []Service{
		{Name: "github", Connector: "github", Script: "github", Kind: "github.issue.changed",
			Args:   map[string]any{"owner": "kelso-test", "name": "widgets"},
			Events: []string{"issue.created", "issue.updated", "issue.closed"}, Class: "activity", Type: "issue.created",
			change: func(at time.Time, n int, tag string) fakes.Change {
				return fakes.Change{At: at, Kind: fakes.ChangeCreate, Target: "kelso-test/widgets", ID: strconv.Itoa(700 + n),
					Data: map[string]any{"title": tag}}
			}},
		{Name: "slack", Connector: "slack", Script: "slack", Kind: "slack.message.created",
			Args:   map[string]any{"channel": fakes.SlackGeneral},
			Events: []string{"message.created"}, Class: "chat", Type: "message.created",
			change: func(at time.Time, n int, tag string) fakes.Change {
				// An explicit ts (the message's id), so a write can address the message without reading it first.
				return fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral,
					ID: fmt.Sprintf("%d.%06d", at.Unix(), 100_000+n), Data: map[string]any{"text": tag}}
			}},
		{Name: "gmail", Connector: "google", Script: "gmail", Kind: "google.mail.message.received",
			Args: map[string]any{"label": "INBOX"}, Events: []string{"mail.received"}, Class: "mail", Type: "mail.received",
			change: func(at time.Time, n int, tag string) fakes.Change {
				return fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: "INBOX", ID: fmt.Sprintf("m9%05d", n),
					Data: map[string]any{"from": "Ann <ann@example.com>", "subject": tag, "body": "Hello from the app test."}}
			}},
		{Name: "calendar", Connector: "google", Script: "calendar", Kind: "google.calendar.event.changed",
			Args:   map[string]any{"calendar": "primary"},
			Events: []string{"calendar.event.created", "calendar.event.updated", "calendar.event.cancelled"}, Class: "activity",
			Type: "calendar.event.created",
			change: func(at time.Time, n int, tag string) fakes.Change {
				return fakes.Change{At: at, Kind: fakes.ChangeCreate, Target: "primary", ID: fmt.Sprintf("evboard%05d", n),
					Data: map[string]any{"summary": tag}}
			}},
		{Name: "jira", Connector: "atlassian", Script: "jira", Kind: "atlassian.jira.issue.changed",
			Args:   map[string]any{"project": fakes.JiraProjectKel},
			Events: []string{"issue.created", "issue.updated", "issue.closed", "issue.reopened", "issue.commented"},
			Class:  "activity", Type: "issue.created",
			change: func(at time.Time, n int, tag string) fakes.Change {
				return fakes.Change{At: at, Kind: fakes.ChangeCreate, Target: "KEL", ID: fmt.Sprintf("KEL-%d", 700+n),
					Data: map[string]any{"summary": tag}}
			}},
		{Name: "gitlab", Connector: "gitlab", Script: "gitlab", Kind: "gitlab.issue.changed",
			Args: map[string]any{"project": fakes.GitLabProject}, Events: []string{"issue.created", "issue.updated", "issue.closed"},
			Class: "activity", Type: "issue.created",
			change: func(at time.Time, n int, tag string) fakes.Change {
				return fakes.Change{At: at, Kind: fakes.ChangeCreate, Target: strconv.Itoa(fakes.GitLabProject),
					ID: strconv.Itoa(700 + n), Data: map[string]any{"title": tag}}
			}},
		{Name: "linear", Connector: "linear", Script: "linear", Kind: "linear.issue.changed",
			Args:   map[string]any{"team": "ENG"},
			Events: []string{"issue.created", "issue.updated", "issue.closed", "issue.reopened", "issue.deleted"},
			Class:  "activity", Type: "issue.created",
			change: func(at time.Time, n int, tag string) fakes.Change {
				return fakes.Change{At: at, Kind: fakes.ChangeCreate, Target: "ENG", ID: fmt.Sprintf("app%d", n),
					Data: map[string]any{"title": tag}}
			}},
		{Name: "mattermost", Connector: "mattermost", Script: "mattermost", Kind: "mattermost.post.created",
			Args: map[string]any{"channel_id": fakes.MattermostTownSquare}, Events: []string{"message.created"},
			Push: "stream", Class: "chat", Type: "message.created",
			change: func(at time.Time, _ int, tag string) fakes.Change {
				return fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare,
					Data: map[string]any{"message": tag}}
			}},
		{Name: "telegram", Connector: "telegram", Script: "telegram", Kind: "telegram.update.received",
			Args:   map[string]any{"chat_id": fakes.TelegramSupergroup},
			Events: []string{"message.created", "message.edited", "message.reacted"}, Push: "long-poll", Class: "chat",
			Type: "message.created",
			change: func(at time.Time, _ int, tag string) fakes.Change {
				return fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: strconv.Itoa(fakes.TelegramSupergroup),
					Data: map[string]any{"text": tag, "from": fakes.TelegramCarol}}
			}},
		{Name: "notion", Connector: "notion", Script: "notion", Kind: "notion.page.changed", Args: map[string]any{},
			Events: []string{"page.created", "page.updated"}, Class: "document", Type: "page.created",
			change: func(at time.Time, n int, tag string) fakes.Change {
				// The key names the created page (NotionScripted): one per change, or two tests' pages collide.
				return fakes.Change{At: at, Kind: fakes.ChangeCreate, Target: fakes.NotionDBTasks, ID: fmt.Sprintf("app-%d", n),
					Data: map[string]any{"title": tag}}
			}},
	}
}

// ServiceNamed returns the service called name.
func ServiceNamed(t testing.TB, name string) Service {
	t.Helper()
	for _, s := range Services() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no service %q", name)
	return Service{}
}

// script returns a service's change script.
func (e *Env) script(name string) *fakes.Script {
	f := e.S.Fakes
	switch name {
	case "github":
		return f.GitHub.Script
	case "slack":
		return f.Slack.Script
	case "gmail":
		return f.Gmail.Script
	case "calendar":
		return f.Calendar.Script
	case "jira":
		return f.Jira.Script
	case "gitlab":
		return f.GitLab.Script
	case "linear":
		return f.Linear.Script
	case "mattermost":
		return f.Mattermost.Script
	case "telegram":
		return f.Telegram.Script
	case "notion":
		return f.Notion.Script
	}
	return nil
}

// Script returns the change script of a service.
func (e *Env) Script(s Service) *fakes.Script { return e.script(s.Script) }

// Change scripts the service's change at the clock's now and applies it; the change's item carries tag. It returns
// the change as applied (its At is the change time the latency probe measures from).
func (e *Env) Change(s Service, n int, tag string) fakes.Change {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	c := s.change(e.Now(), n, tag)
	e.Script(s).At(c)
	return c
}

// ChangeWith scripts s's change like Change, with some of its data fields replaced (a mail's sender and body).
func (e *Env) ChangeWith(s Service, n int, tag string, data map[string]any) fakes.Change {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	c := s.change(e.Now(), n, tag)
	for k, v := range data {
		c.Data[k] = v
	}
	e.Script(s).At(c)
	return c
}

// Apply scripts c on s's fake at the clock's current time (a change of another target than the service's own).
func (e *Env) Apply(s Service, c fakes.Change) fakes.Change {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	c.At = e.Now()
	e.Script(s).At(c)
	return c
}

// Conn returns the connection id of a service.
func (e *Env) Conn(s Service) string { return e.Conns[s.Connector].ID }
