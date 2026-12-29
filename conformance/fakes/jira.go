package fakes

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/clock"
)

// Jira fakes the Jira REST API v2 subset the jira connector uses, for both deployments it supports: a Jira Cloud
// site (HostAtlassianCloud: basic auth with "email:token", /search/jql with nextPageToken, /project/search, users by
// accountId; /search answers 410 as on a real Cloud site) and a Data Center server (HostJiraServer: personal access
// tokens, /search with startAt, /project, users by name). Both hosts share one state, as two views of one site.
//
// The change script (Script) makes scripted changes visible in the API: a ChangeCreate creates an issue in the
// project its Target names (key or id; Data: summary, description, labels, assignee, watchers, duedate, parent: the
// key or id of the issue it is a subtask of), a ChangeUpdate sets
// fields and writes a changelog entry, a ChangeComment adds a comment (a mention is "[~accountid:<id>]" in its
// body; Data "view": "new" writes it as Cloud's new issue view does, its mentions unsearchable), a ChangeDelete removes the issue; each at the change's time, which becomes the issue's updated
// time. API writes happen at the script clock's time. Dates in JQL are read in the account's time zone (cloud: UTC-5,
// JiraCloudTimeZone), as Jira does, so a poller that sends UTC wall-clock times misses changes; relative dates
// ("-5m") don't depend on it.
type Jira struct {
	tokens *Tokens
	clock  *clock.Fake

	mu        sync.Mutex
	users     map[string]JiraUser // handle → user
	projects  []*jiraProjectState
	issues    []*jiraIssueState
	nextIssue int
	nextID    int
	captcha   bool

	// Script is the change script in front of the API.
	Script *Script

	files jiraFileState // attachments (jira_files.go)
	// confluenceMedia serves the media host's URLs of Confluence attachments (confluence.go).
	confluenceMedia func(mid, token, exp string) ([]byte, string, string, bool)
}

// JiraUser is a fixture account. AccountID is its Cloud id; Name and Key its Data Center ids.
type JiraUser struct {
	AccountID   string
	Name        string
	Key         string
	DisplayName string
	Email       string
	TimeZone    string
	zone        *time.Location
}

type jiraProjectState struct {
	ID, Key, Name, Description, Type string
	access                           []string // handles that can browse it
}

type jiraIssueState struct {
	ID, Key, ProjectID string
	Summary            string
	Description        string
	Status             string // status id (jiraStatuses)
	Type               string
	Priority           string
	Labels             []string
	Assignee, Reporter string   // handles
	Watchers           []string // handles; watching changes neither the issue's updated time nor its changelog
	Resolution         string
	ResolutionDate     time.Time
	Created, Updated   time.Time
	DueDate            string // yyyy-mm-dd; "" for none
	Parent             string // the parent's id, for a subtask
	Comments           []jiraCommentState
	Histories          []jiraHistoryState
	RemoteLinks        []JiraRemoteLink // jira_links.go
}

type jiraCommentState struct {
	ID, Author, Body string
	Created, Updated time.Time
	Restricted       string
	// Untokenized is a comment written in Jira Cloud's new issue view, whose mentions the search index doesn't
	// tokenize (JRACLOUD-72207): "comment ~ currentUser()" doesn't find it, though REST renders the mention as
	// usual. A ChangeComment sets it with Data "view": "new".
	Untokenized bool
}

// indexed returns the comment's text as the search index holds it: an untokenized comment's mentions are plain
// text (the user's display name), not the account's id.
func (c jiraCommentState) indexed() string {
	if !c.Untokenized {
		return c.Body
	}
	return jiraMentionMarkup.ReplaceAllString(c.Body, "@user")
}

// jiraMentionMarkup matches REST v2's mention markup.
var jiraMentionMarkup = regexp.MustCompile(`\[~[^\[\]]*\]`)

type jiraHistoryState struct {
	ID, Author string
	Created    time.Time
	Items      []JiraChangeItem
}

// JiraChangeItem is one changelog item.
type JiraChangeItem struct {
	Field      string  `json:"field"`
	FieldType  string  `json:"fieldtype"`
	From       *string `json:"from"`
	FromString *string `json:"fromString"`
	To         *string `json:"to"`
	ToString   *string `json:"toString"`
}

type jiraStatus struct {
	name, category string
}

// The fake's workflow: three statuses and a transition into each.
var jiraStatuses = map[string]jiraStatus{
	JiraStatusToDo:       {"To Do", "new"},
	JiraStatusInProgress: {"In Progress", "indeterminate"},
	JiraStatusDone:       {"Done", "done"},
}

// Statuses and transitions of the fake's workflow.
const (
	JiraStatusToDo       = "10000"
	JiraStatusInProgress = "3"
	JiraStatusDone       = "10001"

	JiraTransitionToDo  = "11"
	JiraTransitionStart = "21"
	JiraTransitionDone  = "31"
)

// jiraPriorities are the fake's priorities by id; an issue holds the name.
var jiraPriorities = []struct{ id, name string }{{"1", "Highest"}, {"2", "High"}, {"3", "Medium"}, {"4", "Low"}, {"5", "Lowest"}}

// JiraIssueType is an issue type as a project answers it.
type JiraIssueType struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Subtask bool   `json:"subtask"`
}

// JiraIssueTypes are every project's issue types.
var JiraIssueTypes = []JiraIssueType{{ID: "10001", Name: "Task"}, {ID: "10002", Name: "Bug"}, {ID: "10003", Name: "Sub-task", Subtask: true}}

// jiraTypeID is the id of the issue type with a name, the first type's for a name the fake doesn't know (a script's).
func jiraTypeID(name string) string {
	for _, t := range JiraIssueTypes {
		if t.Name == name {
			return t.ID
		}
	}
	return JiraIssueTypes[0].ID
}

// jiraPriority renders a priority by its name.
func jiraPriority(name string) map[string]any {
	for _, p := range jiraPriorities {
		if p.name == name {
			return map[string]any{"id": p.id, "name": p.name, "iconUrl": "https://" + HostAtlassianCloud + "/images/icons/priorities/" + strings.ToLower(name) + ".svg"}
		}
	}
	return map[string]any{"id": "3", "name": name}
}

var jiraTransitions = []struct{ id, name, to string }{
	{JiraTransitionToDo, "Back to do", JiraStatusToDo},
	{JiraTransitionStart, "Start progress", JiraStatusInProgress},
	{JiraTransitionDone, "Done", JiraStatusDone},
}

// jiraTime is Jira's timestamp layout.
const jiraTime = "2006-01-02T15:04:05.000-0700"

func newJira(t *Tokens, clk *clock.Fake) *Jira {
	j := &Jira{tokens: t, clock: clk, users: map[string]JiraUser{}, nextIssue: 10100, nextID: 20000}
	loadJiraFixtures(j)
	j.Script = NewScript(clk, j.scriptAuth)
	j.Script.Apply = j.apply
	return j
}

// RequireCaptcha makes the next authenticated request answer 403 with X-Seraph-LoginReason AUTHENTICATION_DENIED,
// as Data Center does after failed sign-ins.
func (j *Jira) RequireCaptcha() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.captcha = true
}

// JiraIssue is an issue's state, for assertions after a write.
type JiraIssue struct {
	ID, Key, ProjectID, Summary, Status, Assignee, Resolution string
	Labels                                                    []string
	Comments                                                  []string // bodies
	Updated                                                   time.Time
}

// Issue returns an issue's current state by id or key.
func (j *Jira) Issue(idOrKey string) (JiraIssue, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	is := j.find(idOrKey)
	if is == nil {
		return JiraIssue{}, false
	}
	out := JiraIssue{ID: is.ID, Key: is.Key, ProjectID: is.ProjectID, Summary: is.Summary,
		Status: jiraStatuses[is.Status].name, Assignee: is.Assignee, Resolution: is.Resolution,
		Labels: slices.Clone(is.Labels), Updated: is.Updated}
	for _, c := range is.Comments {
		out.Comments = append(out.Comments, c.Body)
	}
	return out, true
}

func (j *Jira) find(idOrKey string) *jiraIssueState {
	for _, is := range j.issues {
		if is.ID == idOrKey || strings.EqualFold(is.Key, idOrKey) {
			return is
		}
	}
	return nil
}

func (j *Jira) project(idOrKey string) *jiraProjectState {
	for _, p := range j.projects {
		if p.ID == idOrKey || strings.EqualFold(p.Key, idOrKey) {
			return p
		}
	}
	return nil
}

func (j *Jira) id() string { j.nextID++; return strconv.Itoa(j.nextID) }

// --- the change script ---

// apply makes a scripted change visible in the API (Script.Apply). Data keys: summary, description, status (a status
// name or id), labels ([]string or []any), assignee and reporter (a handle or ""), type, priority, duedate
// (yyyy-mm-dd or ""), watchers (the whole list; no changelog entry and no updated time, as on Jira), author (a
// handle; default JiraOtherHandle), body (comments).
func (j *Jira) apply(c Change) {
	j.mu.Lock()
	defer j.mu.Unlock()
	author, _ := c.Data["author"].(string)
	if author == "" {
		author = JiraOtherHandle
	}
	switch c.Kind {
	case ChangeCreate:
		p := j.project(c.Target)
		if p == nil {
			return
		}
		is := j.newIssue(p, str(c.Data, "summary"), str(c.Data, "description"), author, c.At)
		if c.ID != "" {
			is.Key = c.ID
		}
		if l := strs(c.Data["labels"]); l != nil {
			is.Labels = l
		}
		is.Assignee = str(c.Data, "assignee")
		is.Watchers = strs(c.Data["watchers"])
		is.DueDate = str(c.Data, "duedate")
		if parent := j.find(str(c.Data, "parent")); parent != nil {
			is.Parent, is.Type = parent.ID, "Sub-task"
		}
	case ChangeUpdate:
		is := j.find(c.ID)
		if is == nil {
			return
		}
		if w, ok := c.Data["watchers"]; ok && len(c.Data) == 1 {
			is.Watchers = strs(w) // watching moves neither the updated time nor the changelog
			return
		}
		var items []JiraChangeItem
		for _, k := range sortedKeys(c.Data) {
			if k == "author" {
				continue
			}
			items = append(items, j.set(is, k, c.Data[k])...)
		}
		is.Updated = c.At
		j.history(is, author, c.At, items)
	case ChangeComment:
		is := j.find(c.ID)
		if is == nil {
			return
		}
		is.Comments = append(is.Comments, jiraCommentState{ID: j.id(), Author: author, Body: str(c.Data, "body"), Created: c.At, Updated: c.At, Untokenized: str(c.Data, "view") == "new"})
		is.Updated = c.At
	case ChangeDelete:
		j.issues = slices.DeleteFunc(j.issues, func(is *jiraIssueState) bool { return is.ID == c.ID || strings.EqualFold(is.Key, c.ID) })
	}
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func strs(v any) []string {
	switch t := v.(type) {
	case []string:
		return slices.Clone(t)
	case []any:
		out := []string{}
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (j *Jira) newIssue(p *jiraProjectState, summary, description, reporter string, at time.Time) *jiraIssueState {
	j.nextIssue++
	n := 0
	for _, is := range j.issues {
		if is.ProjectID == p.ID {
			n++
		}
	}
	is := &jiraIssueState{ID: strconv.Itoa(j.nextIssue), Key: fmt.Sprintf("%s-%d", p.Key, n+1), ProjectID: p.ID,
		Summary: summary, Description: description, Status: JiraStatusToDo, Type: "Task", Priority: "Medium",
		Labels: []string{}, Reporter: reporter, Created: at, Updated: at}
	j.issues = append(j.issues, is)
	return is
}

func ptr(s string) *string { return &s }

// set changes one field and returns its changelog items.
func (j *Jira) set(is *jiraIssueState, field string, v any) []JiraChangeItem {
	switch field {
	case "summary", "description", "type", "priority", "duedate":
		s, _ := v.(string)
		var old *string
		switch field {
		case "duedate":
			old, is.DueDate = ptr(is.DueDate), s
		case "summary":
			old, is.Summary = ptr(is.Summary), s
		case "description":
			old, is.Description = ptr(is.Description), s
		case "type":
			old, is.Type = ptr(is.Type), s
		case "priority":
			old, is.Priority = ptr(is.Priority), s
		}
		name := field
		if field == "type" {
			name = "issuetype"
		}
		return []JiraChangeItem{{Field: name, FieldType: "jira", FromString: old, ToString: ptr(s)}}
	case "status":
		s, _ := v.(string)
		to := ""
		for id, st := range jiraStatuses {
			if id == s || strings.EqualFold(st.name, s) {
				to = id
			}
		}
		if to == "" || to == is.Status {
			return nil
		}
		return j.moveTo(is, to)
	case "labels":
		old := strings.Join(is.Labels, " ")
		is.Labels = strs(v)
		return []JiraChangeItem{{Field: "labels", FieldType: "jira", FromString: ptr(old), ToString: ptr(strings.Join(is.Labels, " "))}}
	case "assignee", "reporter":
		s, _ := v.(string)
		at := &is.Assignee
		if field == "reporter" {
			at = &is.Reporter
		}
		old := *at
		*at = s
		return []JiraChangeItem{{Field: field, FieldType: "jira", From: ptr(old), To: ptr(s)}}
	case "watchers":
		is.Watchers = strs(v)
		return nil
	default:
		// A custom field: recorded in the changelog only.
		s := fmt.Sprint(v)
		return []JiraChangeItem{{Field: field, FieldType: "custom", ToString: &s}}
	}
}

// moveTo changes the status, setting or clearing the resolution as the Done transition does.
func (j *Jira) moveTo(is *jiraIssueState, to string) []JiraChangeItem {
	from := is.Status
	is.Status = to
	items := []JiraChangeItem{{Field: "status", FieldType: "jira", From: ptr(from), FromString: ptr(jiraStatuses[from].name),
		To: ptr(to), ToString: ptr(jiraStatuses[to].name)}}
	switch {
	case jiraStatuses[to].category == "done" && is.Resolution == "":
		is.Resolution, is.ResolutionDate = "Done", j.clock.Now()
		items = append(items, JiraChangeItem{Field: "resolution", FieldType: "jira", To: ptr("10000"), ToString: ptr("Done")})
	case jiraStatuses[to].category != "done" && is.Resolution != "":
		items = append(items, JiraChangeItem{Field: "resolution", FieldType: "jira", From: ptr("10000"), FromString: ptr(is.Resolution)})
		is.Resolution, is.ResolutionDate = "", time.Time{}
	}
	return items
}

func (j *Jira) history(is *jiraIssueState, author string, at time.Time, items []JiraChangeItem) {
	if len(items) == 0 {
		return
	}
	is.Histories = append(is.Histories, jiraHistoryState{ID: j.id(), Author: author, Created: at, Items: items})
}

// --- HTTP ---

func (j *Jira) handler() http.Handler {
	mux := http.NewServeMux()
	const api = "/rest/api/2"
	mux.HandleFunc("GET "+api+"/myself", j.auth(j.myself))
	mux.HandleFunc("GET "+api+"/user", j.auth(j.getUser))
	mux.HandleFunc("GET "+api+"/project", j.auth(j.listProjects))
	mux.HandleFunc("GET "+api+"/project/search", j.auth(j.cloudOnly(j.searchProjects)))
	mux.HandleFunc("GET "+api+"/project/{project}", j.auth(j.getProject))
	mux.HandleFunc("GET "+api+"/search/jql", j.auth(j.cloudOnly(j.search)))
	mux.HandleFunc("GET "+api+"/search", j.auth(j.serverOnly(j.search)))
	mux.HandleFunc("GET "+api+"/issue/{issue}", j.auth(j.issue(j.getIssue)))
	mux.HandleFunc("POST "+api+"/issue", j.auth(j.createIssue))
	mux.HandleFunc("PUT "+api+"/issue/{issue}", j.auth(j.issue(j.editIssue)))
	mux.HandleFunc("GET "+api+"/issue/{issue}/comment", j.auth(j.issue(j.listComments)))
	mux.HandleFunc("GET "+api+"/issue/{issue}/remotelink", j.auth(j.issue(j.listRemoteLinks)))
	mux.HandleFunc("POST "+api+"/issue/{issue}/comment", j.auth(j.issue(j.addComment)))
	mux.HandleFunc("GET "+api+"/issue/{issue}/transitions", j.auth(j.issue(j.listTransitions)))
	mux.HandleFunc("POST "+api+"/issue/{issue}/transitions", j.auth(j.issue(j.doTransition)))
	mux.HandleFunc("PUT "+api+"/issue/{issue}/assignee", j.auth(j.issue(j.assign)))
	j.fileRoutes(mux, api) // jira_files.go
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { jiraError(w, http.StatusNotFound, "Not Found") })
	return j.Script.Handler(mux)
}

// jiraCredential returns the credential of a request: "email:token" from basic auth on the Cloud host, the bearer
// token on the Data Center host.
func jiraCredential(r *http.Request) string {
	if jiraCloud(r) {
		h := r.Header.Get("Authorization")
		if len(h) > 6 && strings.EqualFold(h[:6], "Basic ") {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[6:]))
			if err == nil {
				return string(b)
			}
		}
		return ""
	}
	return bearer(r)
}

func jiraCloud(r *http.Request) bool {
	host := strings.ToLower(r.Host)
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	return host == HostAtlassianCloud
}

// jiraDeployment is the grant scope that binds a fixture credential to one deployment's host.
func jiraDeployment(cloud bool) string {
	if cloud {
		return "cloud"
	}
	return "data_center"
}

func (j *Jira) scriptAuth(r *http.Request) bool {
	g, ok := j.tokens.Lookup(ServiceAtlassian, jiraCredential(r))
	return ok && slices.Contains(g.Scopes, jiraDeployment(jiraCloud(r)))
}

type jiraCall struct {
	w     http.ResponseWriter
	r     *http.Request
	user  JiraUser
	who   string // handle
	cloud bool
	issue *jiraIssueState
}

func jiraError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"errorMessages": []string{msg}, "errors": map[string]string{}})
}

func (j *Jira) auth(next func(*jiraCall)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		grant, ok := j.tokens.Lookup(ServiceAtlassian, jiraCredential(r))
		cloud := jiraCloud(r)
		if !ok || !slices.Contains(grant.Scopes, jiraDeployment(cloud)) {
			w.Header().Set("X-Seraph-LoginReason", "AUTHENTICATED_FAILED")
			jiraError(w, http.StatusUnauthorized, "You are not authenticated. Authentication required to perform this operation.")
			return
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.captcha {
			j.captcha = false
			w.Header().Set("X-Seraph-LoginReason", "AUTHENTICATION_DENIED")
			jiraError(w, http.StatusForbidden, "CAPTCHA_CHALLENGE; login-url=https://"+r.Host+"/login.jsp")
			return
		}
		next(&jiraCall{w: w, r: r, user: j.users[grant.Account], who: grant.Account, cloud: cloud})
	}
}

func (j *Jira) cloudOnly(next func(*jiraCall)) func(*jiraCall) {
	return func(c *jiraCall) {
		if !c.cloud {
			jiraError(c.w, http.StatusNotFound, "Not Found")
			return
		}
		next(c)
	}
}

func (j *Jira) serverOnly(next func(*jiraCall)) func(*jiraCall) {
	return func(c *jiraCall) {
		if c.cloud {
			jiraError(c.w, http.StatusGone, "The requested API has been removed. Please migrate to the /rest/api/2/search/jql API.")
			return
		}
		next(c)
	}
}

func (j *Jira) visible(p *jiraProjectState, who string) bool {
	return p != nil && slices.Contains(p.access, who)
}

func (j *Jira) issue(next func(*jiraCall)) func(*jiraCall) {
	return func(c *jiraCall) {
		is := j.find(c.r.PathValue("issue"))
		if is == nil || !j.visible(j.project(is.ProjectID), c.who) {
			jiraError(c.w, http.StatusNotFound, "Issue does not exist or you do not have permission to see it.")
			return
		}
		c.issue = is
		next(c)
	}
}

// --- rendering ---

func (j *Jira) renderUser(handle string, cloud bool) any {
	u, ok := j.users[handle]
	if !ok {
		return nil
	}
	if cloud {
		return map[string]any{"accountId": u.AccountID, "displayName": u.DisplayName, "active": true,
			"timeZone": u.TimeZone, "self": "https://" + HostAtlassianCloud + "/rest/api/2/user?accountId=" + u.AccountID}
	}
	return map[string]any{"name": u.Name, "key": u.Key, "displayName": u.DisplayName, "emailAddress": u.Email,
		"active": true, "timeZone": u.TimeZone, "self": "https://" + HostJiraServer + "/rest/api/2/user?username=" + u.Name}
}

func jt(t time.Time) string { return t.UTC().Format(jiraTime) }

func (j *Jira) renderProject(p *jiraProjectState) map[string]any {
	return map[string]any{"id": p.ID, "key": p.Key, "name": p.Name, "description": p.Description, "projectTypeKey": p.Type,
		"self": "https://" + HostAtlassianCloud + "/rest/api/2/project/" + p.ID}
}

func (j *Jira) renderComment(c jiraCommentState, cloud bool) map[string]any {
	out := map[string]any{"id": c.ID, "author": j.renderUser(c.Author, cloud), "body": c.Body,
		"created": jt(c.Created), "updated": jt(c.Updated)}
	if c.Restricted != "" {
		out["visibility"] = map[string]string{"type": "role", "value": c.Restricted}
	}
	return out
}

// renderIssue renders an issue with the fields asked for ("" or *all: every field) and, with expand=changelog, its
// changelog.
// jiraIssueSelf is an issue's REST URL as Jira answers it in self.
func jiraIssueSelf(id string, cloud bool) string {
	if cloud {
		return "https://" + HostAtlassianCloud + "/rest/api/3/issue/" + id
	}
	return "https://" + HostJiraServer + "/rest/api/2/issue/" + id
}

func (j *Jira) renderIssue(is *jiraIssueState, fields string, changelog, cloud bool) map[string]any {
	// fields is a list of field ids, *all or *navigable (every field the fake has), and -<id> exclusions.
	want := func(f string) bool {
		list := strings.Split(fields, ",")
		if slices.Contains(list, "-"+f) {
			return false
		}
		return fields == "" || slices.Contains(list, "*all") || slices.Contains(list, "*navigable") || slices.Contains(list, f)
	}
	st := jiraStatuses[is.Status]
	p := j.project(is.ProjectID)
	all := map[string]any{
		"summary":     is.Summary,
		"description": nil,
		"status": map[string]any{"id": is.Status, "name": st.name,
			"statusCategory": map[string]any{"key": st.category}},
		"issuetype":      map[string]any{"id": jiraTypeID(is.Type), "name": is.Type},
		"priority":       jiraPriority(is.Priority),
		"labels":         slices.Clone(is.Labels),
		"assignee":       j.renderUser(is.Assignee, cloud),
		"reporter":       j.renderUser(is.Reporter, cloud),
		"project":        map[string]any{"id": p.ID, "key": p.Key, "name": p.Name},
		"created":        jt(is.Created),
		"updated":        jt(is.Updated),
		"resolution":     nil,
		"resolutiondate": nil,
	}
	if is.Description != "" {
		all["description"] = j.renderMentions(is.Description, cloud)
	}
	all["duedate"] = nil
	if is.DueDate != "" {
		all["duedate"] = is.DueDate
	}
	subtasks := []any{}
	for _, st := range j.issues {
		if st.Parent == is.ID && st.Type == "Sub-task" { // a child of a level above (an epic's) is no subtask
			sst := jiraStatuses[st.Status]
			subtasks = append(subtasks, map[string]any{"id": st.ID, "key": st.Key, "fields": map[string]any{
				"summary": st.Summary, "status": map[string]any{"id": st.Status, "name": sst.name,
					"statusCategory": map[string]any{"key": sst.category}},
				"priority": map[string]any{"id": "3", "name": st.Priority}, "issuetype": map[string]any{"id": "10003", "name": st.Type, "subtask": true}}})
		}
	}
	all["subtasks"] = subtasks
	all["parent"] = nil
	if par := j.find(is.Parent); is.Parent != "" && par != nil {
		pst := jiraStatuses[par.Status]
		all["parent"] = map[string]any{"id": par.ID, "key": par.Key, "self": jiraIssueSelf(par.ID, cloud), "fields": map[string]any{
			"summary": par.Summary, "status": map[string]any{"id": par.Status, "name": pst.name,
				"statusCategory": map[string]any{"key": pst.category}},
			"priority": map[string]any{"id": "3", "name": par.Priority}, "issuetype": map[string]any{"id": jiraTypeID(par.Type), "name": par.Type}}}
	}
	if is.Resolution != "" {
		all["resolution"] = map[string]any{"id": "10000", "name": is.Resolution}
		all["resolutiondate"] = jt(is.ResolutionDate)
	}
	comments := []any{}
	for _, c := range is.Comments {
		comments = append(comments, j.renderComment(c, cloud))
	}
	all["comment"] = map[string]any{"comments": comments, "maxResults": len(comments), "total": len(comments), "startAt": 0}
	j.renderAttachments(is, all, cloud) // jira_files.go
	f := map[string]any{}
	for k, v := range all {
		if want(k) {
			f[k] = v
		}
	}
	host := HostJiraServer
	if cloud {
		host = HostAtlassianCloud
	}
	out := map[string]any{"id": is.ID, "key": is.Key, "self": "https://" + host + "/rest/api/2/issue/" + is.ID, "fields": f}
	if changelog {
		hs := []any{}
		for _, h := range is.Histories {
			hs = append(hs, map[string]any{"id": h.ID, "author": j.renderUser(h.Author, cloud), "created": jt(h.Created), "items": h.Items})
		}
		out["changelog"] = map[string]any{"startAt": 0, "maxResults": len(hs), "total": len(hs), "histories": hs}
	}
	return out
}

// renderMentions writes Cloud's mention markup ("[~accountid:<id>]") as Data Center's ("[~<user name>]") on the
// Data Center host, as each deployment's REST v2 renders a mention.
func (j *Jira) renderMentions(text string, cloud bool) string {
	if cloud {
		return text
	}
	for _, u := range j.users {
		text = strings.ReplaceAll(text, "[~accountid:"+u.AccountID+"]", "[~"+u.Name+"]")
	}
	return text
}

// --- handlers ---

func (j *Jira) myself(c *jiraCall) {
	writeJSON(c.w, http.StatusOK, j.renderUser(c.who, c.cloud))
}

// getUser answers /user?accountId= on Cloud and /user?username= or /user?key= on Data Center.
func (j *Jira) getUser(c *jiraCall) {
	q := c.r.URL.Query()
	for handle, u := range j.users {
		if c.cloud && q.Get("accountId") != "" && u.AccountID == q.Get("accountId") ||
			!c.cloud && q.Get("username") != "" && u.Name == q.Get("username") ||
			!c.cloud && q.Get("key") != "" && u.Key == q.Get("key") {
			writeJSON(c.w, http.StatusOK, j.renderUser(handle, c.cloud))
			return
		}
	}
	jiraError(c.w, http.StatusNotFound, "The user named does not exist.")
}

func (j *Jira) visibleProjects(who string) []*jiraProjectState {
	var out []*jiraProjectState
	for _, p := range j.projects {
		if j.visible(p, who) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b *jiraProjectState) int { return strings.Compare(a.Key, b.Key) })
	return out
}

func (j *Jira) listProjects(c *jiraCall) {
	out := []any{}
	for _, p := range j.visibleProjects(c.who) {
		out = append(out, j.renderProject(p))
	}
	writeJSON(c.w, http.StatusOK, out)
}

// offsetPage applies startAt and maxResults.
func offsetPage(r *http.Request, n, def, maxN int) (start, end int, ok bool) {
	q := r.URL.Query()
	start, max := 0, def
	if v := q.Get("startAt"); v != "" {
		s, err := strconv.Atoi(v)
		if err != nil || s < 0 {
			return 0, 0, false
		}
		start = s
	}
	if v := q.Get("maxResults"); v != "" {
		m, err := strconv.Atoi(v)
		if err != nil || m < 0 {
			return 0, 0, false
		}
		max = min(m, maxN)
	}
	start = min(start, n)
	return start, min(start+max, n), true
}

func (j *Jira) searchProjects(c *jiraCall) {
	ps := j.visibleProjects(c.who)
	start, end, ok := offsetPage(c.r, len(ps), 50, 100)
	if !ok {
		jiraError(c.w, http.StatusBadRequest, "Invalid paging parameters.")
		return
	}
	vals := []any{}
	for _, p := range ps[start:end] {
		vals = append(vals, j.renderProject(p))
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"values": vals, "startAt": start, "maxResults": end - start,
		"total": len(ps), "isLast": end >= len(ps)})
}

func (j *Jira) getProject(c *jiraCall) {
	p := j.project(c.r.PathValue("project"))
	if !j.visible(p, c.who) {
		jiraError(c.w, http.StatusNotFound, "No project could be found with key '"+c.r.PathValue("project")+"'.")
		return
	}
	out := j.renderProject(p)
	out["issueTypes"] = JiraIssueTypes // the project read has them; the lists don't
	writeJSON(c.w, http.StatusOK, out)
}

const jiraTokenPrefix = "pg_"

func (j *Jira) search(c *jiraCall) {
	q := c.r.URL.Query()
	u := j.users[c.who]
	query, err := parseJQL(q.Get("jql"))
	var hits []*jiraIssueState
	if err == nil {
		env := jqlEnv{now: j.clock.Now(), tz: u.zone, user: c.who, j: j}
		for _, is := range j.issues {
			if !j.visible(j.project(is.ProjectID), c.who) {
				continue
			}
			ok, merr := env.match(query.where, is)
			if merr != nil {
				err = merr
				break
			}
			if ok {
				hits = append(hits, is)
			}
		}
	}
	if err != nil {
		jiraError(c.w, http.StatusBadRequest, "Error in the JQL Query: "+err.Error())
		return
	}
	if c.cloud && query.where == nil {
		// Jira Cloud's /search/jql refuses a query without a search restriction.
		jiraError(c.w, http.StatusBadRequest, "Unbounded JQL queries are not allowed here. Please add a search restriction to your query.")
		return
	}
	order := query.order
	if len(order) == 0 {
		order = []jqlOrder{{field: "key", desc: true}}
	}
	slices.SortStableFunc(hits, func(a, b *jiraIssueState) int {
		for _, o := range order {
			var d int
			switch o.field {
			case "updated":
				d = a.Updated.Compare(b.Updated)
			case "created":
				d = a.Created.Compare(b.Created)
			default:
				ai, _ := strconv.Atoi(a.ID)
				bi, _ := strconv.Atoi(b.ID)
				d = ai - bi
			}
			if o.desc {
				d = -d
			}
			if d != 0 {
				return d
			}
		}
		return 0
	})
	var start, end int
	if c.cloud {
		if tok := q.Get("nextPageToken"); tok != "" {
			n, err := strconv.Atoi(strings.TrimPrefix(tok, jiraTokenPrefix))
			if !strings.HasPrefix(tok, jiraTokenPrefix) || err != nil || n < 0 {
				jiraError(c.w, http.StatusBadRequest, "The nextPageToken is invalid.")
				return
			}
			q.Set("startAt", strconv.Itoa(n))
		} else {
			q.Del("startAt")
		}
		c.r.URL.RawQuery = q.Encode()
	}
	start, end, ok := offsetPage(c.r, len(hits), 50, 100)
	if !ok {
		jiraError(c.w, http.StatusBadRequest, "Invalid paging parameters.")
		return
	}
	changelog := slices.Contains(strings.Split(q.Get("expand"), ","), "changelog")
	issues := []any{}
	for _, is := range hits[start:end] {
		issues = append(issues, j.renderIssue(is, q.Get("fields"), changelog, c.cloud))
	}
	if c.cloud {
		out := map[string]any{"issues": issues, "isLast": end >= len(hits)}
		if end < len(hits) {
			out["nextPageToken"] = jiraTokenPrefix + strconv.Itoa(end)
		}
		writeJSON(c.w, http.StatusOK, out)
		return
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"issues": issues, "startAt": start, "maxResults": end - start, "total": len(hits)})
}

func (j *Jira) getIssue(c *jiraCall) {
	q := c.r.URL.Query()
	changelog := slices.Contains(strings.Split(q.Get("expand"), ","), "changelog")
	out := j.renderIssue(c.issue, q.Get("fields"), changelog, c.cloud)
	if slices.Contains(strings.Split(q.Get("expand"), ","), "editmeta") {
		out["editmeta"] = map[string]any{"fields": j.editMeta(c.issue)}
	}
	writeJSON(c.w, http.StatusOK, out)
}

// editMeta is the fake's edit screen: summary (required), description, due date (not on a subtask's screen), labels,
// priority and assignee. The reporter, type and status are not on it.
func (j *Jira) editMeta(is *jiraIssueState) map[string]any {
	field := func(name, typ, items string, required bool, ops ...string) map[string]any {
		schema := map[string]any{"type": typ, "system": strings.ToLower(name)}
		if items != "" {
			schema["items"] = items
		}
		return map[string]any{"required": required, "name": name, "key": strings.ToLower(name), "schema": schema, "operations": ops}
	}
	priorities := []any{}
	for _, p := range jiraPriorities {
		priorities = append(priorities, jiraPriority(p.name))
	}
	pr := field("Priority", "priority", "", false, "set")
	pr["allowedValues"] = priorities
	m := map[string]any{
		"summary":     field("Summary", "string", "", true, "set"),
		"description": field("Description", "string", "", false, "set"),
		"labels":      field("Labels", "array", "string", false, "add", "set", "remove"),
		"priority":    pr,
		"assignee":    field("Assignee", "user", "", false, "set"),
		"comment":     field("Comment", "comments-page", "", false, "add", "edit", "remove"),
	}
	// Jira Service Management's request participants and organizations: custom fields that open the request to
	// their members in the customer portal.
	custom := func(id, name, items, key string) map[string]any {
		return map[string]any{"required": false, "name": name, "key": id, "operations": []string{"add", "set", "remove"},
			"schema": map[string]any{"type": "array", "items": items, "custom": key, "customId": 10050}}
	}
	m["customfield_10050"] = custom("customfield_10050", "Request participants", "user", "com.atlassian.servicedesk:sd-request-participants")
	m["customfield_10051"] = custom("customfield_10051", "Organizations", "sd-customerorganization", "com.atlassian.servicedesk:sd-customer-organizations")
	m["duedate"] = field("Due date", "date", "", false, "set")
	m["duedate"].(map[string]any)["key"] = "duedate"
	if is.Type == "Sub-task" {
		delete(m, "duedate")
	}
	return m
}

// editIssue supports what the connector sends: {"update": {"labels": [{"add": …}, {"remove": …}]}}, or {"fields":
// {…}} with the fields of the fake's edit screen (editMeta).
func (j *Jira) editIssue(c *jiraCall) {
	var body struct {
		Fields map[string]json.RawMessage     `json:"fields"`
		Update map[string][]map[string]string `json:"update"`
	}
	if err := json.NewDecoder(c.r.Body).Decode(&body); err != nil || len(body.Fields) > 0 && len(body.Update) > 0 {
		jiraError(c.w, http.StatusBadRequest, "The fake edits fields or labels, not both.")
		return
	}
	if len(body.Fields) > 0 {
		j.editFields(c, body.Fields)
		return
	}
	for k := range body.Update {
		if k != "labels" {
			jiraError(c.w, http.StatusBadRequest, "Field '"+k+"' cannot be set. It is not on the appropriate screen, or unknown.")
			return
		}
	}
	is := c.issue
	before := strings.Join(is.Labels, " ")
	for _, op := range body.Update["labels"] {
		for verb, l := range op {
			if strings.ContainsAny(l, " \t\n") || l == "" {
				jiraError(c.w, http.StatusBadRequest, "The label '"+l+"' contains spaces which is invalid.")
				return
			}
			switch verb {
			case "add":
				if !slices.Contains(is.Labels, l) {
					is.Labels = append(is.Labels, l)
				}
			case "remove":
				is.Labels = slices.DeleteFunc(is.Labels, func(x string) bool { return x == l })
			default:
				jiraError(c.w, http.StatusBadRequest, "Unknown operation.")
				return
			}
		}
	}
	now := j.clock.Now()
	is.Updated = now
	j.history(is, c.who, now, []JiraChangeItem{{Field: "labels", FieldType: "jira", FromString: ptr(before), ToString: ptr(strings.Join(is.Labels, " "))}})
	c.w.WriteHeader(http.StatusNoContent)
}

// createIssue answers POST /issue: an issue of the project and type its fields name by id, 201 with its id and key.
func (j *Jira) createIssue(c *jiraCall) {
	var body struct {
		Fields struct {
			Project     struct{ ID string }
			IssueType   struct{ ID string }
			Summary     string
			Description string
			Labels      []string
			Assignee    map[string]string
		}
	}
	if err := json.NewDecoder(c.r.Body).Decode(&body); err != nil {
		jiraError(c.w, http.StatusBadRequest, "Invalid request payload.")
		return
	}
	f, errs := body.Fields, map[string]string{}
	p := j.project(f.Project.ID)
	if f.Project.ID == "" || !j.visible(p, c.who) {
		errs["project"] = "valid project is required"
	}
	i := slices.IndexFunc(JiraIssueTypes, func(t JiraIssueType) bool { return t.ID == f.IssueType.ID })
	switch {
	case i < 0:
		errs["issuetype"] = "Specify an issue type"
	case JiraIssueTypes[i].Subtask:
		errs["parent"] = "Issue type is a sub-task but parent issue key or id not specified."
	}
	if strings.TrimSpace(f.Summary) == "" {
		errs["summary"] = "You must specify a summary of the issue."
	} else if strings.Contains(f.Summary, "\n") {
		errs["summary"] = "The summary is invalid because it contains newline characters."
	}
	for _, l := range f.Labels {
		if l == "" || strings.ContainsAny(l, " \t\n") {
			errs["labels"] = "The label '" + l + "' contains spaces which is invalid."
		}
	}
	handle := ""
	if f.Assignee != nil {
		for h, u := range j.users {
			if c.cloud && f.Assignee["accountId"] == u.AccountID || !c.cloud && f.Assignee["name"] == u.Name {
				handle = h
			}
		}
		if handle == "" || p != nil && !slices.Contains(p.access, handle) {
			errs["assignee"] = "User cannot be assigned issues."
		}
	}
	if len(errs) > 0 {
		writeJSON(c.w, http.StatusBadRequest, map[string]any{"errorMessages": []string{}, "errors": errs})
		return
	}
	is := j.newIssue(p, f.Summary, f.Description, c.who, j.clock.Now())
	is.Type, is.Assignee = JiraIssueTypes[i].Name, handle
	is.Labels = append(is.Labels, f.Labels...)
	writeJSON(c.w, http.StatusCreated, map[string]any{"id": is.ID, "key": is.Key, "self": jiraIssueSelf(is.ID, c.cloud)})
}

// editFields sets fields as Jira's edit does: every field on the issue's edit screen, checked before any is set;
// errors as Jira answers them, by field.
func (j *Jira) editFields(c *jiraCall, fields map[string]json.RawMessage) {
	is := c.issue
	meta := j.editMeta(is)
	errs := map[string]string{}
	type set struct {
		field string
		v     any
	}
	var sets []set
	for k, raw := range fields {
		m, ok := meta[k].(map[string]any)
		if !ok || !slices.Contains(m["operations"].([]string), "set") {
			errs[k] = "Field '" + k + "' cannot be set. It is not on the appropriate screen, or unknown."
			continue
		}
		null := string(raw) == "null"
		switch k {
		case "summary", "description", "duedate":
			var v *string
			if json.Unmarshal(raw, &v) != nil || k == "summary" && (v == nil || *v == "") {
				errs[k] = "Field '" + k + "' is invalid."
				continue
			}
			if k == "duedate" && v != nil {
				if _, err := time.Parse("2006-01-02", *v); err != nil {
					errs[k] = "Error parsing date string: " + *v
					continue
				}
			}
			s := ""
			if v != nil {
				s = *v
			}
			sets = append(sets, set{k, s})
		case "labels":
			var v []string
			if json.Unmarshal(raw, &v) != nil {
				errs[k] = "Field 'labels' is invalid."
				continue
			}
			for _, l := range v {
				if l == "" || strings.ContainsAny(l, " \t\n") {
					errs[k] = "The label '" + l + "' contains spaces which is invalid."
				}
			}
			if v == nil {
				v = []string{}
			}
			sets = append(sets, set{k, v})
		case "priority":
			var v struct{ ID, Name string }
			if null || json.Unmarshal(raw, &v) != nil {
				errs[k] = "Priority is required."
				continue
			}
			name := ""
			for _, p := range jiraPriorities {
				if v.ID != "" && p.id == v.ID || v.ID == "" && v.Name != "" && p.name == v.Name {
					name = p.name
				}
			}
			if name == "" {
				errs[k] = "Specify the Priority (id or name) in the string format"
				continue
			}
			sets = append(sets, set{k, name})
		case "assignee":
			handle := ""
			if !null {
				var v map[string]string
				if json.Unmarshal(raw, &v) != nil {
					errs[k] = "expected Object"
					continue
				}
				for h, u := range j.users {
					if c.cloud && v["accountId"] != "" && u.AccountID == v["accountId"] || !c.cloud && v["name"] != "" && u.Name == v["name"] ||
						!c.cloud && v["key"] != "" && u.Key == v["key"] {
						handle = h
					}
				}
				if handle == "" || !slices.Contains(j.project(is.ProjectID).access, handle) {
					errs[k] = "User cannot be assigned issues."
					continue
				}
			}
			sets = append(sets, set{k, handle})
		}
	}
	if len(errs) > 0 {
		writeJSON(c.w, http.StatusBadRequest, map[string]any{"errorMessages": []string{}, "errors": errs})
		return
	}
	slices.SortFunc(sets, func(a, b set) int { return strings.Compare(a.field, b.field) })
	var items []JiraChangeItem
	for _, s := range sets {
		items = append(items, j.set(is, s.field, s.v)...)
	}
	now := j.clock.Now()
	is.Updated = now
	j.history(is, c.who, now, items)
	c.w.WriteHeader(http.StatusNoContent)
}

func (j *Jira) listComments(c *jiraCall) {
	cs := c.issue.Comments
	start, end, ok := offsetPage(c.r, len(cs), 50, 100)
	if !ok {
		jiraError(c.w, http.StatusBadRequest, "Invalid paging parameters.")
		return
	}
	out := []any{}
	for _, x := range cs[start:end] {
		out = append(out, j.renderComment(x, c.cloud))
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"comments": out, "startAt": start, "maxResults": end - start, "total": len(cs)})
}

func (j *Jira) addComment(c *jiraCall) {
	var body struct {
		Body any `json:"body"`
	}
	if err := json.NewDecoder(c.r.Body).Decode(&body); err != nil {
		jiraError(c.w, http.StatusBadRequest, "Invalid request payload.")
		return
	}
	s, ok := body.Body.(string)
	if !ok || strings.TrimSpace(s) == "" {
		writeJSON(c.w, http.StatusBadRequest, map[string]any{"errorMessages": []string{}, "errors": map[string]string{"comment": "Comment body can not be empty!"}})
		return
	}
	now := j.clock.Now()
	cm := jiraCommentState{ID: j.id(), Author: c.who, Body: s, Created: now, Updated: now}
	c.issue.Comments = append(c.issue.Comments, cm)
	c.issue.Updated = now
	writeJSON(c.w, http.StatusCreated, j.renderComment(cm, c.cloud))
}

func (j *Jira) available(is *jiraIssueState) []map[string]any {
	out := []map[string]any{}
	for _, t := range jiraTransitions {
		if t.to == is.Status {
			continue
		}
		st := jiraStatuses[t.to]
		out = append(out, map[string]any{"id": t.id, "name": t.name, "to": map[string]any{"id": t.to, "name": st.name,
			"statusCategory": map[string]any{"key": st.category}}})
	}
	return out
}

func (j *Jira) listTransitions(c *jiraCall) {
	writeJSON(c.w, http.StatusOK, map[string]any{"expand": "transitions", "transitions": j.available(c.issue)})
}

func (j *Jira) doTransition(c *jiraCall) {
	var body struct {
		Transition struct {
			ID string `json:"id"`
		} `json:"transition"`
	}
	if err := json.NewDecoder(c.r.Body).Decode(&body); err != nil {
		jiraError(c.w, http.StatusBadRequest, "Invalid request payload.")
		return
	}
	for _, t := range j.available(c.issue) {
		if t["id"] == body.Transition.ID {
			now := j.clock.Now()
			to := jiraTransitions[slices.IndexFunc(jiraTransitions, func(x struct{ id, name, to string }) bool { return x.id == body.Transition.ID })].to
			items := j.moveTo(c.issue, to)
			c.issue.Updated = now
			j.history(c.issue, c.who, now, items)
			c.w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	jiraError(c.w, http.StatusBadRequest, "Transition id '"+body.Transition.ID+"' is not valid for this issue.")
}

func (j *Jira) assign(c *jiraCall) {
	var body map[string]*string
	if err := json.NewDecoder(c.r.Body).Decode(&body); err != nil || len(body) != 1 {
		jiraError(c.w, http.StatusBadRequest, "Invalid request payload.")
		return
	}
	key := "name"
	if c.cloud {
		key = "accountId"
	}
	v, ok := body[key]
	if !ok {
		jiraError(c.w, http.StatusBadRequest, "Missing "+key+".")
		return
	}
	handle := ""
	if v != nil {
		for h, u := range j.users {
			if c.cloud && u.AccountID == *v || !c.cloud && u.Name == *v {
				handle = h
			}
		}
		p := j.project(c.issue.ProjectID)
		if handle == "" || !slices.Contains(p.access, handle) {
			writeJSON(c.w, http.StatusBadRequest, map[string]any{"errorMessages": []string{}, "errors": map[string]string{"assignee": "User '" + *v + "' cannot be assigned issues."}})
			return
		}
	}
	old := c.issue.Assignee
	c.issue.Assignee = handle
	now := j.clock.Now()
	c.issue.Updated = now
	j.history(c.issue, c.who, now, []JiraChangeItem{{Field: "assignee", FieldType: "jira", From: ptr(old), To: ptr(handle)}})
	c.w.WriteHeader(http.StatusNoContent)
}
