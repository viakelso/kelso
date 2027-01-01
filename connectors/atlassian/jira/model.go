package jira

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// Jira's REST v2 shapes, the subset the ops read.

type jUser struct {
	AccountID   string `json:"accountId"` // Cloud
	Name        string `json:"name"`      // Data Center user name
	Key         string `json:"key"`       // Data Center user key
	DisplayName string `json:"displayName"`
	Active      *bool  `json:"active"`
	TimeZone    string `json:"timeZone"`
}

// id is the user's id as ops take it: the accountId on Cloud, the user name on Data Center.
func (u *jUser) id() string {
	if u == nil {
		return ""
	}
	if u.AccountID != "" {
		return u.AccountID
	}
	return u.Name
}

type jStatusCategory struct {
	Key string `json:"key"` // new, indeterminate, done
}

type jStatus struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	StatusCategory jStatusCategory `json:"statusCategory"`
}

type jNamed struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type jProject struct {
	ID          string `json:"id"`
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	TypeKey     string `json:"projectTypeKey"`
	// IssueTypes are the project's issue types; the project read answers them, the project lists don't.
	IssueTypes []jIssueType `json:"issueTypes"`
}

type jIssueType struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Subtask bool   `json:"subtask"`
}

type jComment struct {
	ID         string `json:"id"`
	Author     *jUser `json:"author"`
	Body       string `json:"body"`
	Created    string `json:"created"`
	Updated    string `json:"updated"`
	Visibility *struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"visibility"`
}

type jCommentPage struct {
	Comments   []jComment `json:"comments"`
	StartAt    int        `json:"startAt"`
	MaxResults int        `json:"maxResults"`
	Total      int        `json:"total"`
}

type jIssueFields struct {
	Summary        string        `json:"summary"`
	Description    *string       `json:"description"`
	Status         jStatus       `json:"status"`
	IssueType      jNamed        `json:"issuetype"`
	Priority       *jNamed       `json:"priority"`
	Labels         []string      `json:"labels"`
	Assignee       *jUser        `json:"assignee"`
	Reporter       *jUser        `json:"reporter"`
	Project        jProject      `json:"project"`
	Created        string        `json:"created"`
	Updated        string        `json:"updated"`
	Resolution     *jNamed       `json:"resolution"`
	ResolutionDate *string       `json:"resolutiondate"`
	Comment        *jCommentPage `json:"comment"`
	DueDate        *string       `json:"duedate"`
	Subtasks       []jSubtask    `json:"subtasks"`
	Parent         *jSubtask     `json:"parent"`
}

// jSubtask is one entry of an issue's subtasks field: the subtask's id, key and a few of its fields.
type jSubtask struct {
	ID     string `json:"id"`
	Key    string `json:"key"`
	Fields struct {
		Summary string  `json:"summary"`
		Status  jStatus `json:"status"`
	} `json:"fields"`
}

type jChangeItem struct {
	Field      string  `json:"field"`
	From       *string `json:"from"`
	FromString *string `json:"fromString"`
	To         *string `json:"to"`
	ToString   *string `json:"toString"`
}

type jHistory struct {
	ID      string        `json:"id"`
	Author  *jUser        `json:"author"`
	Created string        `json:"created"`
	Items   []jChangeItem `json:"items"`
}

type jIssue struct {
	ID        string       `json:"id"`
	Key       string       `json:"key"`
	Fields    jIssueFields `json:"fields"`
	Changelog *struct {
		Histories []jHistory `json:"histories"`
	} `json:"changelog"`
}

// issueFields are the fields every issue read asks for: what the projections show. The watch kind's poll asks for
// the same (manifest watches.jira.issue.changed.request.query.fields; TestWatchFieldsMatch).
const issueFields = "summary,description,status,issuetype,priority,labels,assignee,reporter,project,created,updated,resolution,resolutiondate,comment,duedate,subtasks,parent"

// Jira's timestamp layout ("2026-01-15T09:30:00.000+0000"): RFC 3339 without the colon in the offset.
const jiraTime = "2006-01-02T15:04:05.000-0700"

// parseTime parses a Jira timestamp, also in RFC 3339 form; ok is false for anything else.
func parseTime(s string) (time.Time, bool) {
	for _, layout := range []string{jiraTime, time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// --- projections ---

// User is a Jira user in an output: ID is the accountId on Cloud and the user name on Data Center (what
// atlassian.jira.issue.assign takes), Name the display name. E-mail addresses are never projected.
type User struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func projectUser(u *jUser) *User {
	if u == nil || u.id() == "" {
		return nil
	}
	return &User{ID: u.id(), Name: u.DisplayName}
}

// Issue is the projection of one issue (atlassian.jira.issue.get).
type Issue struct {
	ID        string `json:"id"`
	Key       string `json:"key"`
	ProjectID string `json:"project_id"`
	Type      string `json:"type,omitempty"`
	Summary   string `json:"summary"`
	Status    string `json:"status"`
	// StatusCategory is new, indeterminate or done: whether the status counts as open, in progress or closed.
	StatusCategory string   `json:"status_category"`
	Labels         []string `json:"labels"`
	Assignee       *User    `json:"assignee,omitempty"`
	Priority       string   `json:"priority,omitempty" kelso:"view=standard"`
	Reporter       *User    `json:"reporter,omitempty" kelso:"view=standard"`
	Resolution     string   `json:"resolution,omitempty" kelso:"view=standard"`
	// DueDate is the issue's due date, "yyyy-mm-dd" as Jira gives it (a date without a time or zone; 1.3).
	DueDate     string `json:"due_date,omitempty" kelso:"view=standard"`
	Description string `json:"description,omitempty" kelso:"view=standard"`
	// Mentions are the users the description mentions, by the id ops take (User.ID), in order of first mention,
	// at most maxMentions (1.3; mentionsIn). They are text the description's author wrote, so the field maps screen
	// them as free text by the reporter as well as people (pii).
	Mentions []string `json:"mentions,omitempty" kelso:"view=standard"`
	// Subtasks are the issue's subtasks as Jira lists them on the parent (1.3).
	Subtasks []Subtask `json:"subtasks,omitempty" kelso:"view=standard"`
	// Parent is the issue's parent (a subtask's issue; on Cloud also an epic or another level above), by id and key
	// only: it may be in another project.
	Parent   *IssueLink `json:"parent,omitempty"`
	Comments int        `json:"comments,omitempty" kelso:"view=standard"`
	Created  string     `json:"created,omitempty" kelso:"view=full"`
	Updated  string     `json:"updated,omitempty"`
	Resolved string     `json:"resolved,omitempty" kelso:"view=full"`
	URL      string     `json:"url,omitempty" kelso:"view=full"`
	// Truncated: mentions past maxMentions, with how many distinct users the description mentions.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// IssueSummary is one issue of a search: the description only with fields=full. Events of atlassian.jira.issue.changed carry
// it with every field (IssueChanged).
type IssueSummary struct {
	ID             string     `json:"id"`
	Key            string     `json:"key"`
	ProjectID      string     `json:"project_id"`
	Type           string     `json:"type,omitempty"`
	Summary        string     `json:"summary"`
	Status         string     `json:"status"`
	StatusCategory string     `json:"status_category"`
	Labels         []string   `json:"labels"`
	Assignee       *User      `json:"assignee,omitempty"`
	Priority       string     `json:"priority,omitempty" kelso:"view=standard"`
	Reporter       *User      `json:"reporter,omitempty" kelso:"view=standard"`
	Resolution     string     `json:"resolution,omitempty" kelso:"view=standard"`
	Updated        string     `json:"updated,omitempty" kelso:"view=standard"`
	DueDate        string     `json:"due_date,omitempty" kelso:"view=standard"`
	Parent         *IssueLink `json:"parent,omitempty"`
	Comments       int        `json:"comments,omitempty" kelso:"view=full"`
	Description    string     `json:"description,omitempty" kelso:"view=full"`
	Mentions       []string   `json:"mentions,omitempty" kelso:"view=full"`
	Subtasks       []Subtask  `json:"subtasks,omitempty" kelso:"view=full"`
	Created        string     `json:"created,omitempty" kelso:"view=full"`
	Resolved       string     `json:"resolved,omitempty" kelso:"view=full"`
	URL            string     `json:"url,omitempty" kelso:"view=full"`
	// Truncated: as Issue's.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// Subtask is one subtask of an issue: its id (what the ops take), key, summary and status.
type Subtask struct {
	ID             string `json:"id"`
	Key            string `json:"key"`
	Summary        string `json:"summary"`
	Status         string `json:"status"`
	StatusCategory string `json:"status_category"`
}

// IssueLink names another issue by its id (what the ops take) and key.
type IssueLink struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

// browseURL is the issue's page on the site.
func browseURL(host, key string) string {
	if host == "" || key == "" {
		return ""
	}
	return "https://" + strings.ToLower(host) + "/browse/" + key
}

func projectIssue(is jIssue, host string) Issue {
	f := is.Fields
	out := Issue{
		ID: is.ID, Key: is.Key, ProjectID: f.Project.ID, Type: f.IssueType.Name, Summary: f.Summary,
		Status: f.Status.Name, StatusCategory: f.Status.StatusCategory.Key, Labels: f.Labels,
		Assignee: projectUser(f.Assignee), Reporter: projectUser(f.Reporter),
		Created: f.Created, Updated: f.Updated, URL: browseURL(host, is.Key),
	}
	if out.Labels == nil {
		out.Labels = []string{}
	}
	if f.Priority != nil {
		out.Priority = f.Priority.Name
	}
	if f.Resolution != nil {
		out.Resolution = f.Resolution.Name
	}
	if f.ResolutionDate != nil {
		out.Resolved = *f.ResolutionDate
	}
	if f.Description != nil {
		out.Description = *f.Description
		var total int
		out.Mentions, total = mentionsIn(out.Description, strings.HasSuffix(strings.ToLower(host), CloudSuffix))
		if total > len(out.Mentions) {
			out.Truncated.Cut("mentions", total)
		}
	}
	if f.DueDate != nil && dueDate.MatchString(*f.DueDate) {
		out.DueDate = *f.DueDate
	}
	for _, st := range f.Subtasks {
		if _, err := canonicalID(st.ID); err != nil {
			continue
		}
		out.Subtasks = append(out.Subtasks, Subtask{ID: st.ID, Key: st.Key, Summary: st.Fields.Summary,
			Status: st.Fields.Status.Name, StatusCategory: st.Fields.Status.StatusCategory.Key})
	}
	if len(out.Subtasks) < len(f.Subtasks) {
		out.Truncated.Cut("subtasks", len(f.Subtasks)) // a subtask without a Jira id
	}
	if f.Comment != nil {
		out.Comments = max(f.Comment.Total, len(f.Comment.Comments))
	}
	if p := f.Parent; p != nil {
		if id, err := canonicalID(p.ID); err == nil && id == p.ID && keyRE.MatchString(p.Key) {
			out.Parent = &IssueLink{ID: p.ID, Key: p.Key}
		}
	}
	return out
}

func summarise(is Issue) IssueSummary {
	return IssueSummary{
		ID: is.ID, Key: is.Key, ProjectID: is.ProjectID, Type: is.Type, Summary: is.Summary, Status: is.Status,
		StatusCategory: is.StatusCategory, Labels: is.Labels, Assignee: is.Assignee, Priority: is.Priority,
		Reporter: is.Reporter, Resolution: is.Resolution, Updated: is.Updated, DueDate: is.DueDate, Parent: is.Parent, Comments: is.Comments,
		Description: is.Description, Mentions: is.Mentions, Subtasks: is.Subtasks, Created: is.Created,
		Resolved: is.Resolved, URL: is.URL, Truncated: is.Truncated,
	}
}

// Comment is the projection of a comment.
type Comment struct {
	ID     string `json:"id"`
	Author *User  `json:"author,omitempty"`
	Body   string `json:"body"`
	// Restricted names the group or role a restricted comment is visible to; empty for a comment everyone who can
	// browse the issue sees.
	Restricted string `json:"restricted,omitempty"`
	Created    string `json:"created,omitempty"`
	Updated    string `json:"updated,omitempty" kelso:"view=full"`
}

func projectComment(c jComment) Comment {
	out := Comment{ID: c.ID, Author: projectUser(c.Author), Body: c.Body, Created: c.Created, Updated: c.Updated}
	if c.Visibility != nil {
		out.Restricted = c.Visibility.Value
	}
	return out
}

// dueDate is the shape of Jira's duedate ("yyyy-mm-dd"); anything else is dropped, never passed through.
var dueDate = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// maxMentions bounds the mentions a description yields; past it, truncated.mentions counts them all.
const maxMentions = 50

// mentionRE matches a user mention in REST v2's wiki markup: "[~accountid:<id>]" on Cloud, "[~<user name>]" on
// Data Center. The group is the bracket's text, without brackets, a pipe or any Unicode white space and at most
// maxMentionText bytes; mentionID reads the id from it.
var mentionRE = regexp.MustCompile(`\[~([^\[\]|\s\v\x{85}\p{Z}]{1,` + strconv.Itoa(maxMentionText) + `})\]`)

// maxMentionText bounds a mention's bracket text: Cloud's "accountid:" prefix and an id of at most maxMentionID.
const maxMentionText = len(mentionPrefix) + maxMentionID

// maxMentionID bounds a mention's id.
const maxMentionID = 128

// mentionPrefix starts a Cloud mention's text.
const mentionPrefix = "accountid:"

// cloudAccountID is the shape of a Cloud account id ("5b10ac8d82e05b22cc7d4ef5", "712020:00000000-…").
var cloudAccountID = regexp.MustCompile(`^[A-Za-z0-9:_-]{1,` + strconv.Itoa(maxMentionID) + `}$`)

// mentionID returns the id a mention's bracket text names on the deployment, as User.ID holds it: on Cloud the
// account id after "accountid:" (a legacy "[~name]" names no account id), on Data Center the user name (an
// "accountid:" text is Cloud's markup, not a user name). Text that is no such id is no mention.
func mentionID(text string, cloud bool) (string, bool) {
	prefixed := hasPrefixFold(text, mentionPrefix)
	if !cloud {
		return text, !prefixed && len(text) <= maxMentionID
	}
	if !prefixed {
		return "", false
	}
	id := text[len(mentionPrefix):]
	if hasPrefixFold(id, mentionPrefix) || !cloudAccountID.MatchString(id) {
		return "", false
	}
	return id, true
}

// hasPrefixFold reports whether s starts with prefix, ignoring ASCII case.
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// mentionsIn returns the users text mentions on the deployment, in order of first mention, without repeats, at most
// maxMentions, and how many distinct users it mentions.
func mentionsIn(text string, cloud bool) ([]string, int) {
	var out []string
	seen := map[string]bool{}
	eachMention(text, cloud, func(id string) {
		if !seen[id] {
			seen[id] = true
			if len(out) < maxMentions {
				out = append(out, id)
			}
		}
	})
	return out, len(seen)
}

// eachMention calls fn with the id of every mention of text on the deployment, in order, repeats included.
func eachMention(text string, cloud bool, fn func(id string)) {
	for rest := text; ; {
		loc := mentionRE.FindStringSubmatchIndex(rest)
		if loc == nil {
			return
		}
		if id, ok := mentionID(rest[loc[2]:loc[3]], cloud); ok {
			fn(id)
		}
		rest = rest[loc[1]:]
	}
}
