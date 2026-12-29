package github

import (
	"strconv"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// ghThread is a notification thread as GitHub returns it.
type ghThread struct {
	ID         string `json:"id"`
	Unread     bool   `json:"unread"`
	Reason     string `json:"reason"`
	UpdatedAt  string `json:"updated_at"`
	LastReadAt string `json:"last_read_at"`
	Subject    struct {
		Title string `json:"title"`
		URL   string `json:"url"`
		Type  string `json:"type"`
	} `json:"subject"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

// Notification is the projection of a notification thread: something in a repository the account takes part in or
// watches changed.
type Notification struct {
	ID   string `json:"id"`
	Repo string `json:"repo"` // "owner/name" in lower case
	// Reason is why the account is notified: mention, team_mention, review_requested, author, comment, assign,
	// subscribed, state_change, ci_activity, security_alert, …
	Reason string `json:"reason"`
	Unread bool   `json:"unread"`
	// SubjectType is Issue, PullRequest, Commit, Release, Discussion, CheckSuite, …
	SubjectType string `json:"subject_type"`
	Title       string `json:"title"`
	// Number is the issue or pull request number, when the subject is one.
	Number     int    `json:"number,omitempty"`
	UpdatedAt  string `json:"updated_at"`
	LastReadAt string `json:"last_read_at,omitempty" kelso:"view=full"`
	// URL is the subject's page on GitHub, when the subject is an issue or a pull request.
	URL string `json:"url,omitempty" kelso:"view=full"`
}

// subjectRef returns the number and the web page of an issue or pull request subject from its REST URL
// (".../repos/{owner}/{name}/issues/{n}" or ".../pulls/{n}"); 0 and "" for other subjects.
func subjectRef(apiURL, repo string) (int, string) {
	if repo == "" || repoFromURL(apiURL) != repo {
		return 0, ""
	}
	i := strings.LastIndexByte(apiURL, '/')
	n, err := strconv.Atoi(apiURL[i+1:])
	if err != nil || n < 1 || strconv.Itoa(n) != apiURL[i+1:] {
		return 0, ""
	}
	page := ""
	switch {
	case strings.HasSuffix(apiURL[:i], "/issues"):
		page = "issues"
	case strings.HasSuffix(apiURL[:i], "/pulls"):
		page = "pull"
	default:
		return 0, ""
	}
	return n, "https://github.com/" + repo + "/" + page + "/" + strconv.Itoa(n)
}

func projectThread(t ghThread) Notification {
	repo := canonicalFullName(t.Repository.FullName)
	out := Notification{ID: t.ID, Repo: repo, Reason: t.Reason, Unread: t.Unread, SubjectType: t.Subject.Type,
		Title: t.Subject.Title, UpdatedAt: t.UpdatedAt, LastReadAt: t.LastReadAt}
	out.Number, out.URL = subjectRef(t.Subject.URL, repo)
	return out
}

// NotificationListIn lists the account's notification threads.
type NotificationListIn struct {
	kit.PageInput
	kit.View
	All           bool   `json:"all,omitempty" kelso:"summary" doc:"Include threads already read (default: unread only)."`
	Participating bool   `json:"participating,omitempty" kelso:"summary" doc:"Only threads the account takes part in or is mentioned in."`
	Since         string `json:"since,omitempty" kelso:"summary" doc:"Only threads updated at or after this time (RFC 3339, UTC: 2026-01-15T09:30:00Z)." jsonschema:"pattern=^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"`
}

// NotificationList lists the account's notification threads across every repository it can see, most recently
// updated first. It takes no owner or repository, so it has no targets (see the package doc on partitions). A
// thread without a valid repository is dropped, as the watch kind does: repo-scoped data rules match items by repo,
// so an item without one would escape them. Fine-grained personal access tokens can't read notifications (GitHub
// answers 403).
var NotificationList = kit.Op[NotificationListIn, kit.Page[Notification]]{
	ID: "github.notification.list", Version: 1, Title: "List notifications", Summary: "List GitHub notifications of {connection}",
	Run: func(ctx kit.Ctx, in NotificationListIn) (kit.Page[Notification], error) {
		opts := pageQuery(in.PageInput, 50)
		if in.All {
			opts = append(opts, kit.Query("all", "true"))
		}
		if in.Participating {
			opts = append(opts, kit.Query("participating", "true"))
		}
		opts = append(opts, kit.QueryIf("since", in.Since))
		resp, err := doRaw(ctx, request(ctx, "GET", "/notifications", opts...))
		if err != nil {
			return kit.Page[Notification]{}, err
		}
		var raw []ghThread
		if err := decode(ctx, resp, &raw); err != nil {
			return kit.Page[Notification]{}, err
		}
		page := kit.Page[Notification]{Items: make([]Notification, 0, len(raw)), Complete: true}
		for _, t := range raw {
			if n := projectThread(t); n.Repo != "" {
				page.Items = append(page.Items, n)
			} else {
				page.Withhold() // a withheld thread: the page doesn't show everything GitHub sent
			}
		}
		page.Next = nextPage(resp)
		return page, nil
	},
}
