package fakes

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/clock"
)

// Notion fakes the Notion REST API (version 2022-06-28) subset the notion connector uses:
// the integration's bot user, search, pages and their properties, databases and their queries, blocks and
// their children, and comments. It serves HostNotion under /v1. State starts from the fixtures in
// notion_fixtures.go and is mutable per Env.
//
// Like Notion it refuses every request without "Notion-Version: 2022-06-28" (400 missing_version), refuses a
// start_cursor that is null or empty (400 validation_error), answers objects the integration may not see (not
// shared, or unknown) with 404 object_not_found, refuses writes and comments its token's capabilities don't cover
// with 403 restricted_resource, and keeps created and last edited times to the minute. Search lists no page in the
// trash and orders by last edit time only.
//
// Its change script (Script) makes scripted changes visible in the API (Script.Apply), on the script's clock:
//
//	{Kind: ChangeCreate,  Target: <database id>, ID: key, Data: {"title": …, "status"?: option name, "id"?: page id}}
//	{Kind: ChangeUpdate,  Target: <database id>, ID: page id or key, Data: {"title"?, "status"?}}
//	{Kind: ChangeComment, Target: <database id>, ID: page id or key, Data: {"body": …}}  (moves no edit time)
//	{Kind: ChangeDelete,  Target: <database id>, ID: page id or key}                       (moves the page to the trash)
//
// A created page's id is generated; NotionScripted maps the change's key to it. A change for a database or page
// that doesn't exist is ignored.
type Notion struct {
	tokens *Tokens
	oauth  *OAuthServer
	clock  *clock.Fake

	mu          sync.Mutex
	pages       map[string]*NotionPage
	databases   map[string]*NotionDatabase
	blocks      map[string]*NotionBlock
	children    map[string][]string // page or block id → child block ids, in order
	comments    []NotionComment
	scripted    map[string]string // script key → page id
	next        int
	files       *notionFiles             // notion_files.go
	uploads     map[string]*NotionUpload // notion_upload.go
	uploadLimit int                      // the workspace plan's file limit (SetUploadLimit); 0: NotionMaxUpload

	// Script is the change script in front of the API.
	Script *Script
}

// HostNotion is the fake Notion host: the API is under /v1, as on api.notion.com.
const HostNotion = "api.notion.com"

// NotionVersion is the API version every request must name in Notion-Version.
const NotionVersion = "2022-06-28"

// ServiceNotion is the fakes' service name for Notion tokens.
const ServiceNotion = "notion"

// Notion capabilities, as the fake's token grants carry them in Scopes.
const (
	NotionReadContent    = "read_content"
	NotionUpdateContent  = "update_content"
	NotionInsertContent  = "insert_content"
	NotionReadComments   = "read_comments"
	NotionInsertComments = "insert_comments"
)

// Notion fixture tokens (canaries): an integration with every capability, one with read content only, and another
// workspace's integration.
var (
	NotionToken      = canary.New("notion-integration")
	NotionReadToken  = canary.New("notion-read")
	NotionOtherToken = canary.New("notion-other")
)

// The Notion host joins the hosts every Env serves; its test manifest (manifests/notion.json) joins ManifestIDs.
func init() {
	Hosts = append(Hosts, HostNotion)
	ManifestIDs = append(ManifestIDs, ServiceNotion)
}

// NotionParent is an object's parent: Type "database_id", "page_id", "block_id" or "workspace", and its id.
type NotionParent struct {
	Type, ID string
}

// NotionPage is a page. Props holds its property values by property name (database pages); a page outside a
// database has only its title, under the property "title".
type NotionPage struct {
	ID                  string
	Parent              NotionParent
	Title               string
	Props               map[string]NotionValue
	Created, Edited     time.Time
	CreatedBy, EditedBy string
	InTrash             bool
	Shared              bool
}

// NotionValue is a property value of a fake page. Option names an option id of the database's property.
type NotionValue struct {
	Text     string
	Number   *float64
	Option   string
	Options  []string
	People   []string
	Date     string
	DateEnd  string
	Checkbox bool
	URL      string
	// Relations are a relation property's page ids.
	Relations []string
}

// NotionSchemaProp is a database property: its id, type, options (id → name, in order) and, for a relation, the
// database whose pages it links to.
type NotionSchemaProp struct {
	ID, Name, Type string
	Options        [][2]string
	Related        string
}

// NotionDatabase is a database.
type NotionDatabase struct {
	ID, Title, Description string
	Parent                 NotionParent
	Props                  []NotionSchemaProp
	Created, Edited        time.Time
	Shared                 bool
}

// NotionBlock is a block of a page's content.
type NotionBlock struct {
	ID, Type, Text  string
	Parent          NotionParent
	Checked         bool
	Created, Edited time.Time
	EditedBy        string
}

// NotionComment is a comment.
type NotionComment struct {
	ID, Discussion, Text, Author string
	Parent                       NotionParent
	Created                      time.Time
}

// notionCapabilities are all the capabilities an integration can have.
var notionCapabilities = []string{NotionReadContent, NotionUpdateContent, NotionInsertContent, NotionReadComments, NotionInsertComments}

func newNotion(t *Tokens, o *OAuthServer, clk *clock.Fake) *Notion {
	far := time.Now().Add(24 * time.Hour)
	t.Add(NotionToken, Grant{Service: ServiceNotion, Account: NotionBotID, Scopes: notionCapabilities, Expires: far})
	t.Add(NotionReadToken, Grant{Service: ServiceNotion, Account: NotionReadBotID, Scopes: []string{NotionReadContent, NotionReadComments}, Expires: far})
	t.Add(NotionOtherToken, Grant{Service: ServiceNotion, Account: NotionOtherBotID, Scopes: notionCapabilities, Expires: far})
	n := &Notion{tokens: t, oauth: o, clock: clk, pages: map[string]*NotionPage{}, databases: map[string]*NotionDatabase{},
		blocks: map[string]*NotionBlock{}, children: map[string][]string{}, scripted: map[string]string{}}
	n.fixtures()
	n.fileFixtures() // notion_files.go
	n.Script = NewScript(clk, n.scriptAuth)
	n.Script.Apply = n.apply
	return n
}

// Page returns a copy of a page.
func (n *Notion) Page(id string) (NotionPage, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.pages[id]
	if !ok {
		return NotionPage{}, false
	}
	c := *p
	return c, true
}

// Children returns a copy of a page's or block's child blocks, in order.
func (n *Notion) Children(id string) []NotionBlock {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []NotionBlock
	for _, c := range n.children[id] {
		if b, ok := n.blocks[c]; ok {
			out = append(out, *b)
		}
	}
	return out
}

// Comments returns the comments whose parent is the page or block.
func (n *Notion) Comments(id string) []NotionComment {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []NotionComment
	for _, c := range n.comments {
		if c.Parent.ID == id {
			out = append(out, c)
		}
	}
	return out
}

// NotionScripted returns the id of the page a ChangeCreate with key created.
func (n *Notion) NotionScripted(key string) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	id, ok := n.scripted[key]
	return id, ok
}

// newID returns a fresh id in Notion's spelling.
func (n *Notion) newID() string {
	n.next++
	return "f00d" + strconv.FormatInt(int64(1_0000+n.next), 16) + "-0000-4000-8000-" + strings.Repeat("0", 8) +
		strconv.FormatInt(int64(0x1000+n.next), 16)
}

// now is the clock's time, kept to the minute as Notion keeps edit times.
func (n *Notion) now() time.Time { return n.clock.Now().UTC().Truncate(time.Minute) }

// notionTime renders a time as Notion does.
func notionTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// --- the change script ---

func (n *Notion) scriptAuth(r *http.Request) bool {
	_, ok := n.tokens.Lookup(ServiceNotion, bearer(r))
	return ok
}

// pageFor resolves a script change's page: a key from a ChangeCreate or a page id.
func (n *Notion) pageFor(id string) *NotionPage {
	if pid, ok := n.scripted[id]; ok {
		id = pid
	}
	return n.pages[id]
}

func (n *Notion) apply(c Change) {
	n.mu.Lock()
	defer n.mu.Unlock()
	db := n.databases[c.Target]
	if db == nil {
		return
	}
	at := c.At.UTC().Truncate(time.Minute)
	title, _ := c.Data["title"].(string)
	status, _ := c.Data["status"].(string)
	switch c.Kind {
	case ChangeCreate:
		if _, dup := n.scripted[c.ID]; dup {
			return
		}
		// Data["id"] fixes the new page's id (a test that must know it before the script runs); else a fresh one.
		id, _ := c.Data["id"].(string)
		if _, taken := n.pages[id]; id == "" || taken {
			id = n.newID()
		}
		p := &NotionPage{ID: id, Parent: NotionParent{"database_id", db.ID}, Title: title,
			Props: map[string]NotionValue{}, Created: at, Edited: at, CreatedBy: NotionAlice, EditedBy: NotionAlice, Shared: true}
		if o := optionID(db, "Status", status); o != "" {
			p.Props["Status"] = NotionValue{Option: o}
		}
		n.pages[p.ID] = p
		n.scripted[c.ID] = p.ID
	case ChangeUpdate:
		p := n.pageFor(c.ID)
		if p == nil || p.Parent.ID != db.ID {
			return
		}
		if title != "" {
			p.Title = title
		}
		if o := optionID(db, "Status", status); o != "" {
			p.Props["Status"] = NotionValue{Option: o}
		}
		p.Edited, p.EditedBy = at, NotionAlice
	case ChangeComment:
		p := n.pageFor(c.ID)
		if p == nil || p.Parent.ID != db.ID {
			return
		}
		body, _ := c.Data["body"].(string)
		id := n.newID()
		n.comments = append(n.comments, NotionComment{ID: id, Discussion: n.newID(), Text: body, Author: NotionAlice,
			Parent: NotionParent{"page_id", p.ID}, Created: at})
	case ChangeDelete:
		p := n.pageFor(c.ID)
		if p == nil || p.Parent.ID != db.ID {
			return
		}
		p.InTrash, p.Edited, p.EditedBy = true, at, NotionAlice
	}
}

// optionID returns the id of a database property's option by name, or "".
func optionID(db *NotionDatabase, prop, name string) string {
	for _, p := range db.Props {
		if p.Name != prop {
			continue
		}
		for _, o := range p.Options {
			if o[1] == name {
				return o[0]
			}
		}
	}
	return ""
}

// --- HTTP ---

func (n *Notion) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+NotionAuthorizePath, n.authorize)
	mux.HandleFunc("POST "+NotionTokenPath, n.token)
	mux.HandleFunc("GET /v1/users/me", n.auth("", n.me))
	mux.HandleFunc("GET /v1/users/{id}", n.auth("", n.getUser))
	mux.HandleFunc("POST /v1/search", n.auth(NotionReadContent, n.search))
	mux.HandleFunc("GET /v1/pages/{id}", n.auth(NotionReadContent, n.getPage))
	mux.HandleFunc("PATCH /v1/pages/{id}", n.auth(NotionUpdateContent, n.patchPage))
	mux.HandleFunc("GET /v1/databases/{id}", n.auth(NotionReadContent, n.getDatabase))
	mux.HandleFunc("POST /v1/databases/{id}/query", n.auth(NotionReadContent, n.query))
	mux.HandleFunc("GET /v1/blocks/{id}", n.auth(NotionReadContent, n.getBlock))
	mux.HandleFunc("GET /v1/blocks/{id}/children", n.auth(NotionReadContent, n.listChildren))
	mux.HandleFunc("PATCH /v1/blocks/{id}/children", n.auth(NotionInsertContent, n.appendChildren))
	mux.HandleFunc("GET /v1/comments", n.auth(NotionReadComments, n.listComments))
	mux.HandleFunc("POST /v1/comments", n.auth(NotionInsertComments, n.createComment))
	mux.HandleFunc("POST /v1/file_uploads", n.auth(NotionInsertContent, n.createFileUpload))
	mux.HandleFunc("POST /v1/file_uploads/{id}/send", n.auth(NotionInsertContent, n.sendFileUpload))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		notionErr(w, http.StatusBadRequest, "invalid_request_url", "Invalid request URL.")
	})
	return n.Script.Handler(mux)
}

// Notion's OAuth endpoints, on its API host.
const (
	NotionAuthorizePath = "/v1/oauth/authorize"
	NotionTokenPath     = "/v1/oauth/token"
)

// authorize is the authorization page: Notion requires owner=user.
func (n *Notion) authorize(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("owner") != "user" {
		notionErr(w, http.StatusBadRequest, "validation_error", "query failed validation: query.owner should be `user`.")
		return
	}
	n.oauth.authorize(w, r)
}

// token is the token endpoint: it needs a version header as every request does.
func (n *Notion) token(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Notion-Version") != NotionVersion {
		notionErr(w, http.StatusBadRequest, "missing_version", "Notion-Version header failed validation.")
		return
	}
	n.oauth.token(w, r)
}

// notionErr writes Notion's error body.
func notionErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"object": "error", "status": status, "code": code, "message": msg})
}

// auth checks the version header, the token and the capability a route needs ("" for none).
func (n *Notion) auth(capability string, h func(http.ResponseWriter, *http.Request, Grant)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g, ok := n.tokens.Lookup(ServiceNotion, bearer(r))
		if !ok {
			notionErr(w, http.StatusUnauthorized, "unauthorized", "API token is invalid.")
			return
		}
		if r.Header.Get("Notion-Version") != NotionVersion {
			notionErr(w, http.StatusBadRequest, "missing_version", "Notion-Version header failed validation.")
			return
		}
		if capability != "" && !slices.Contains(g.Scopes, capability) {
			notionErr(w, http.StatusForbidden, "restricted_resource", "Insufficient permissions for this endpoint.")
			return
		}
		multipart := strings.HasSuffix(r.URL.Path, "/send") && strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data")
		if (r.Method == http.MethodPost || r.Method == http.MethodPatch) && !multipart && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			notionErr(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
			return
		}
		h(w, r, g)
	}
}

// visible reports whether the integration of g may see objects of the fixtures' workspace.
func visible(g Grant) bool { return g.Account != NotionOtherBotID }

func (n *Notion) me(w http.ResponseWriter, _ *http.Request, g Grant) {
	ws, id := NotionWorkspace, NotionWorkspaceID
	if !visible(g) {
		ws, id = "Other Workspace", "5bace000-0000-4000-8000-000000000002"
	}
	// An app's token belongs to the person who signed in, an internal integration's to the workspace.
	owner := map[string]any{"type": "workspace", "workspace": true}
	if g.Client != "" {
		owner = map[string]any{"type": "user", "user": map[string]any{"object": "user", "id": NotionAlice}}
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "user", "id": g.Account, "name": "kelso", "avatar_url": nil,
		"type": "bot", "bot": map[string]any{"owner": owner, "workspace_id": id, "workspace_name": ws}})
}

// getUser answers GET /users/{id}: a person the fixtures name (without the e-mail address, which needs another
// capability), else 404 as Notion answers an id that isn't a user of the workspace.
func (n *Notion) getUser(w http.ResponseWriter, r *http.Request, _ Grant) {
	id := notionID(r.PathValue("id"))
	name, ok := notionUserNames[id]
	if !ok {
		notionErr(w, http.StatusNotFound, "object_not_found", "Could not find user with ID: "+r.PathValue("id")+".")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "user", "id": id, "name": name, "avatar_url": nil, "type": "person",
		"person": map[string]any{}})
}

// notionID normalises an id from a path or body: Notion accepts it with or without hyphens. "" means malformed.
func notionID(s string) string {
	s = strings.ToLower(s)
	c := strings.ReplaceAll(s, "-", "")
	if len(c) != 32 || strings.Trim(c, "0123456789abcdef") != "" {
		return ""
	}
	if len(s) != 32 && len(s) != 36 {
		return ""
	}
	return c[:8] + "-" + c[8:12] + "-" + c[12:16] + "-" + c[16:20] + "-" + c[20:]
}

func notFound(w http.ResponseWriter, id string) {
	notionErr(w, http.StatusNotFound, "object_not_found", "Could not find object with ID: "+id+". Make sure the relevant pages and databases are shared with your integration.")
}

// pathID reads the {id} path value, answering validation_error for a malformed one.
func pathID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := notionID(r.PathValue("id"))
	if id == "" {
		notionErr(w, http.StatusBadRequest, "validation_error", "path failed validation: path.id should be a valid uuid, instead was `\""+r.PathValue("id")+"\"`.")
		return "", false
	}
	return id, true
}

// pageVisible reports whether the integration sees a page: it is shared, or lies below a shared page or database.
func (n *Notion) pageVisible(p *NotionPage) bool {
	for range 32 {
		if p == nil {
			return false
		}
		if p.Shared {
			return true
		}
		switch p.Parent.Type {
		case "page_id":
			p = n.pages[p.Parent.ID]
		case "database_id":
			db := n.databases[p.Parent.ID]
			return db != nil && db.Shared
		default:
			return false
		}
	}
	return false
}

// blockVisible reports whether the integration sees a block: its page is visible. Notion documents no nesting
// limit; maxBlockChain only guards the loop against a cycle, far deeper than any connector walks.
func (n *Notion) blockVisible(b *NotionBlock) bool {
	for range maxBlockChain {
		switch b.Parent.Type {
		case "page_id":
			return n.pageVisible(n.pages[b.Parent.ID])
		case "block_id":
			nb := n.blocks[b.Parent.ID]
			if nb == nil {
				return false
			}
			b = nb
		default:
			return false
		}
	}
	return false
}

// maxBlockChain bounds the parents blockVisible follows.
const maxBlockChain = 1024

// decode reads a JSON object body.
func decodeNotion(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := readBody(r)
	if err == nil && json.Unmarshal(body, v) == nil {
		return true
	}
	notionErr(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
	return false
}

// pageArgs reads page_size and start_cursor from a body or query. ok is false after an error answer.
func pageArgs(w http.ResponseWriter, size any, cursor any, hasCursor bool) (int, int, bool) {
	ps := 100
	switch v := size.(type) {
	case nil:
	case float64:
		if v < 1 || v > 100 || v != float64(int(v)) {
			notionErr(w, http.StatusBadRequest, "validation_error", "body.page_size should be ≤ `100`.")
			return 0, 0, false
		}
		ps = int(v)
	default:
		notionErr(w, http.StatusBadRequest, "validation_error", "page_size should be a number.")
		return 0, 0, false
	}
	start := 0
	if hasCursor {
		s, ok := cursor.(string)
		if !ok || s == "" {
			notionErr(w, http.StatusBadRequest, "validation_error", "start_cursor should be a string or `undefined`.")
			return 0, 0, false
		}
		k, err := strconv.Atoi(strings.TrimPrefix(s, "nc-"))
		if err != nil || !strings.HasPrefix(s, "nc-") || k < 0 {
			notionErr(w, http.StatusBadRequest, "validation_error", "start_cursor is not valid.")
			return 0, 0, false
		}
		start = k
	}
	return ps, start, true
}

// writeList writes one page of a list.
func writeList(w http.ResponseWriter, items []map[string]any, ps, start int, typ string) {
	end := min(start+ps, len(items))
	if start > len(items) {
		start = len(items)
	}
	var next any
	if end < len(items) {
		next = "nc-" + strconv.Itoa(end)
	}
	res := items[start:end]
	if res == nil {
		res = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "results": res, "next_cursor": next,
		"has_more": next != nil, "type": typ, typ: map[string]any{}})
}

func (n *Notion) search(w http.ResponseWriter, r *http.Request, g Grant) {
	var body map[string]any
	if !decodeNotion(w, r, &body) {
		return
	}
	cur, hasCur := body["start_cursor"]
	ps, start, ok := pageArgs(w, body["page_size"], cur, hasCur)
	if !ok {
		return
	}
	object := ""
	if f, ok := body["filter"].(map[string]any); ok {
		if f["property"] != "object" || (f["value"] != "page" && f["value"] != "database") {
			notionErr(w, http.StatusBadRequest, "validation_error", "body.filter failed validation.")
			return
		}
		object = f["value"].(string)
	}
	asc := false
	if s, ok := body["sort"].(map[string]any); ok {
		if s["timestamp"] != "last_edited_time" || (s["direction"] != "ascending" && s["direction"] != "descending") {
			notionErr(w, http.StatusBadRequest, "validation_error", "body.sort failed validation.")
			return
		}
		asc = s["direction"] == "ascending"
	}
	q, _ := body["query"].(string)
	q = strings.ToLower(q)
	n.mu.Lock()
	type hit struct {
		edited time.Time
		id     string
		obj    map[string]any
	}
	var hits []hit
	if visible(g) {
		if object != "database" {
			for _, p := range n.pages {
				if !p.InTrash && n.pageVisible(p) && strings.Contains(strings.ToLower(p.Title), q) {
					hits = append(hits, hit{p.Edited, p.ID, n.pageJSON(p)})
				}
			}
		}
		if object != "page" {
			for _, d := range n.databases {
				if d.Shared && strings.Contains(strings.ToLower(d.Title), q) {
					hits = append(hits, hit{d.Edited, d.ID, n.databaseJSON(d)})
				}
			}
		}
	}
	n.mu.Unlock()
	slices.SortFunc(hits, func(a, b hit) int {
		if c := a.edited.Compare(b.edited); c != 0 {
			if asc {
				return c
			}
			return -c
		}
		return strings.Compare(a.id, b.id)
	})
	items := make([]map[string]any, len(hits))
	for i, h := range hits {
		items[i] = h.obj
	}
	writeList(w, items, ps, start, "page_or_database")
}

func (n *Notion) getPage(w http.ResponseWriter, r *http.Request, g Grant) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.pages[id]
	if p == nil || !visible(g) || !n.pageVisible(p) {
		notFound(w, id)
		return
	}
	writeJSON(w, http.StatusOK, n.pageJSON(p))
}

func (n *Notion) patchPage(w http.ResponseWriter, r *http.Request, g Grant) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var body struct {
		Properties map[string]map[string]json.RawMessage `json:"properties"`
	}
	if !decodeNotion(w, r, &body) {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.pages[id]
	if p == nil || !visible(g) || !n.pageVisible(p) {
		notFound(w, id)
		return
	}
	props := []NotionSchemaProp{{ID: "title", Name: "title", Type: "title"}} // a page outside a database
	if db := n.databases[p.Parent.ID]; p.Parent.Type == "database_id" && db != nil {
		props = db.Props
	}
	changes := map[string]NotionValue{}
	title, setTitle := "", false
	for key, val := range body.Properties {
		var sp *NotionSchemaProp
		for i := range props {
			if props[i].ID == key || props[i].Name == key {
				sp = &props[i]
			}
		}
		if sp == nil || len(val) != 1 {
			notionErr(w, http.StatusBadRequest, "validation_error", key+" is not a property that exists.")
			return
		}
		raw, ok := val[sp.Type]
		if !ok {
			notionErr(w, http.StatusBadRequest, "validation_error", "body.properties."+key+" should be defined, instead was `undefined`.")
			return
		}
		v := p.Props[sp.Name]
		msg := ""
		switch sp.Type {
		case "title", "rich_text":
			var rt []struct {
				Text struct {
					Content string `json:"content"`
				} `json:"text"`
			}
			if json.Unmarshal(raw, &rt) != nil || len(rt) > 100 {
				msg = "body.properties." + key + "." + sp.Type + " should be an array of at most 100 rich text objects."
				break
			}
			text := ""
			for _, x := range rt {
				if len([]rune(x.Text.Content)) > 2000 {
					msg = "body.properties." + key + "." + sp.Type + "[].text.content.length should be ≤ `2000`."
				}
				text += x.Text.Content
			}
			if sp.Type == "title" {
				title, setTitle = text, true
				continue
			}
			v.Text = text
		case "status", "select":
			if string(raw) == "null" {
				v.Option = ""
				break
			}
			opt, found := notionOption(sp, raw)
			if !found {
				msg = "Invalid " + sp.Type + " option. Option \"" + opt + "\" does not exist."
			}
			v.Option = opt
		case "multi_select":
			var refs []json.RawMessage
			if json.Unmarshal(raw, &refs) != nil {
				msg = "body.properties." + key + ".multi_select should be an array."
				break
			}
			v.Options = []string{}
			for _, ref := range refs {
				opt, found := notionOption(sp, ref)
				if !found {
					msg = "Invalid multi_select option. Option \"" + opt + "\" does not exist."
				}
				v.Options = append(v.Options, opt)
			}
		case "people":
			var refs []struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(raw, &refs) != nil {
				msg = "body.properties." + key + ".people should be an array."
				break
			}
			v.People = []string{}
			for _, ref := range refs {
				if _, known := notionUserNames[ref.ID]; !known {
					msg = "Could not find user with ID: " + ref.ID + "."
				}
				v.People = append(v.People, ref.ID)
			}
		case "date":
			var d *struct {
				Start string  `json:"start"`
				End   *string `json:"end"`
			}
			if json.Unmarshal(raw, &d) != nil || d != nil && d.Start == "" {
				msg = "body.properties." + key + ".date.start should be defined."
				break
			}
			v.Date, v.DateEnd = "", ""
			if d != nil {
				v.Date = d.Start
				if d.End != nil {
					v.DateEnd = *d.End
				}
			}
		case "number":
			if json.Unmarshal(raw, &v.Number) != nil {
				msg = "body.properties." + key + ".number should be a number or `null`."
			}
		case "checkbox":
			if json.Unmarshal(raw, &v.Checkbox) != nil {
				msg = "body.properties." + key + ".checkbox should be a boolean."
			}
		case "relation":
			var refs []struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(raw, &refs) != nil {
				msg = "body.properties." + key + ".relation should be an array."
				break
			}
			// As Notion does, a page that isn't in the database the relation links to is left out without an error.
			v.Relations = []string{}
			for _, ref := range refs {
				if rp := n.pages[ref.ID]; rp != nil && rp.Parent.Type == "database_id" && rp.Parent.ID == sp.Related {
					v.Relations = append(v.Relations, ref.ID)
				}
			}
		case "url":
			var u *string
			if json.Unmarshal(raw, &u) != nil {
				msg = "body.properties." + key + ".url should be a string or `null`."
			}
			v.URL = ""
			if u != nil {
				v.URL = *u
			}
		default:
			msg = "Cannot update a " + sp.Type + " property."
		}
		if msg != "" {
			notionErr(w, http.StatusBadRequest, "validation_error", msg)
			return
		}
		changes[sp.Name] = v
	}
	if p.Props == nil && len(changes) > 0 {
		p.Props = map[string]NotionValue{}
	}
	for k, v := range changes {
		p.Props[k] = v
	}
	if setTitle {
		p.Title = title
	}
	p.Edited, p.EditedBy = n.now(), g.Account
	writeJSON(w, http.StatusOK, n.pageJSON(p))
}

// notionOption finds an option of a property by {"id"} or {"name"}: its id, or the name asked for when there is none
// (the fake creates no option).
func notionOption(sp *NotionSchemaProp, raw json.RawMessage) (string, bool) {
	var opt struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if json.Unmarshal(raw, &opt) != nil {
		return "", false
	}
	for _, o := range sp.Options {
		if (opt.ID != "" && o[0] == opt.ID) || (opt.ID == "" && o[1] == opt.Name) {
			return o[0], true
		}
	}
	if opt.ID != "" {
		return opt.ID, false
	}
	return opt.Name, false
}

func (n *Notion) getDatabase(w http.ResponseWriter, r *http.Request, g Grant) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	d := n.databases[id]
	if d == nil || !d.Shared || !visible(g) {
		notFound(w, id)
		return
	}
	writeJSON(w, http.StatusOK, n.databaseJSON(d))
}

func (n *Notion) query(w http.ResponseWriter, r *http.Request, g Grant) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var body map[string]any
	if !decodeNotion(w, r, &body) {
		return
	}
	cur, hasCur := body["start_cursor"]
	ps, start, ok := pageArgs(w, body["page_size"], cur, hasCur)
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	d := n.databases[id]
	if d == nil || !d.Shared || !visible(g) {
		notFound(w, id)
		return
	}
	var match func(p *NotionPage) bool
	if f, ok := body["filter"]; ok {
		var err string
		if match, err = n.filter(d, f); err != "" {
			notionErr(w, http.StatusBadRequest, "validation_error", err)
			return
		}
	}
	var pages []*NotionPage
	for _, p := range n.pages {
		if p.Parent.Type == "database_id" && p.Parent.ID == id && !p.InTrash && (match == nil || match(p)) {
			pages = append(pages, p)
		}
	}
	asc := false
	if s, ok := body["sorts"].([]any); ok && len(s) > 0 {
		m, _ := s[0].(map[string]any)
		if m["timestamp"] != "last_edited_time" {
			notionErr(w, http.StatusBadRequest, "validation_error", "The fake sorts only by last_edited_time.")
			return
		}
		asc = m["direction"] == "ascending"
	}
	slices.SortFunc(pages, func(a, b *NotionPage) int {
		if c := a.Edited.Compare(b.Edited); c != 0 {
			if asc {
				return c
			}
			return -c
		}
		return strings.Compare(a.ID, b.ID)
	})
	items := make([]map[string]any, len(pages))
	for i, p := range pages {
		items[i] = n.pageJSON(p)
	}
	writeList(w, items, ps, start, "page_or_database")
}

// filter compiles the filters the fake understands: a status or select equals (by property id or name), a last
// edit time after, and "and" of them.
func (n *Notion) filter(d *NotionDatabase, f any) (func(*NotionPage) bool, string) {
	m, ok := f.(map[string]any)
	if !ok {
		return nil, "body.filter should be an object."
	}
	if and, ok := m["and"].([]any); ok {
		var fs []func(*NotionPage) bool
		for _, c := range and {
			cf, err := n.filter(d, c)
			if err != "" {
				return nil, err
			}
			fs = append(fs, cf)
		}
		return func(p *NotionPage) bool {
			for _, f := range fs {
				if !f(p) {
					return false
				}
			}
			return true
		}, ""
	}
	if m["timestamp"] == "last_edited_time" {
		c, _ := m["last_edited_time"].(map[string]any)
		after, _ := c["after"].(string)
		t, err := time.Parse(time.RFC3339, after)
		if err != nil {
			return nil, "body.filter.last_edited_time.after should be a date."
		}
		return func(p *NotionPage) bool { return p.Edited.After(t) }, ""
	}
	key, _ := m["property"].(string)
	for _, sp := range d.Props {
		if sp.ID != key && sp.Name != key {
			continue
		}
		c, ok := m[sp.Type].(map[string]any)
		eq, ok2 := c["equals"].(string)
		if !ok || !ok2 || (sp.Type != "status" && sp.Type != "select") {
			return nil, "body.filter failed validation."
		}
		name := sp.Name
		return func(p *NotionPage) bool {
			for _, o := range sp.Options {
				if o[0] == p.Props[name].Option {
					return o[1] == eq
				}
			}
			return false
		}, ""
	}
	return nil, "Could not find property with name or id: " + key
}

func (n *Notion) getBlock(w http.ResponseWriter, r *http.Request, g Grant) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if p := n.pages[id]; p != nil && visible(g) && n.pageVisible(p) {
		writeJSON(w, http.StatusOK, n.pageBlockJSON(p))
		return
	}
	b := n.blocks[id]
	if b == nil || !visible(g) || !n.blockVisible(b) {
		notFound(w, id)
		return
	}
	writeJSON(w, http.StatusOK, n.blockJSON(b))
}

func (n *Notion) listChildren(w http.ResponseWriter, r *http.Request, g Grant) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	var size any
	if s := q.Get("page_size"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil {
			notionErr(w, http.StatusBadRequest, "validation_error", "page_size should be a number.")
			return
		}
		size = float64(v)
	}
	ps, start, ok := pageArgs(w, size, q.Get("start_cursor"), q.Has("start_cursor"))
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.containerVisible(id, g) {
		notFound(w, id)
		return
	}
	var items []map[string]any
	for _, c := range n.children[id] {
		if b := n.blocks[c]; b != nil {
			items = append(items, n.blockJSON(b))
		} else if p := n.pages[c]; p != nil {
			items = append(items, n.pageBlockJSON(p))
		}
	}
	writeList(w, items, ps, start, "block")
}

// containerVisible reports whether id is a visible page or block.
func (n *Notion) containerVisible(id string, g Grant) bool {
	if !visible(g) {
		return false
	}
	if p := n.pages[id]; p != nil {
		return n.pageVisible(p)
	}
	b := n.blocks[id]
	return b != nil && n.blockVisible(b)
}

func (n *Notion) appendChildren(w http.ResponseWriter, r *http.Request, g Grant) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var body struct {
		Children []map[string]json.RawMessage `json:"children"`
	}
	if !decodeNotion(w, r, &body) {
		return
	}
	if len(body.Children) == 0 || len(body.Children) > 100 {
		notionErr(w, http.StatusBadRequest, "validation_error", "body.children should have 1 to 100 items.")
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.containerVisible(id, g) {
		notFound(w, id)
		return
	}
	at := n.now()
	var added []map[string]any
	for _, c := range body.Children {
		var typ string
		if json.Unmarshal(c["type"], &typ) == nil && slices.Contains(notionUploadBlocks, typ) { // notion_upload.go
			b, ok := n.uploadedBlock(w, id, typ, c[typ], at, g)
			if !ok {
				return
			}
			added = append(added, n.blockJSON(b))
			continue
		}
		if json.Unmarshal(c["type"], &typ) != nil || !slices.Contains([]string{"paragraph", "bulleted_list_item", "numbered_list_item", "to_do"}, typ) {
			notionErr(w, http.StatusBadRequest, "validation_error", "The fake appends only text blocks.")
			return
		}
		var content struct {
			RichText []struct {
				Text struct {
					Content string `json:"content"`
				} `json:"text"`
			} `json:"rich_text"`
			Checked bool `json:"checked"`
		}
		if json.Unmarshal(c[typ], &content) != nil || len(content.RichText) == 0 || len(content.RichText) > 100 {
			notionErr(w, http.StatusBadRequest, "validation_error", "body.children failed validation.")
			return
		}
		var text strings.Builder
		for _, rt := range content.RichText {
			if len([]rune(rt.Text.Content)) > 2000 {
				notionErr(w, http.StatusBadRequest, "validation_error", "body.children[].rich_text[].text.content.length should be ≤ `2000`.")
				return
			}
			text.WriteString(rt.Text.Content)
		}
		parent := NotionParent{"page_id", id}
		if n.blocks[id] != nil {
			parent = NotionParent{"block_id", id}
		}
		b := &NotionBlock{ID: n.newID(), Type: typ, Text: text.String(), Parent: parent, Checked: content.Checked,
			Created: at, Edited: at, EditedBy: g.Account}
		n.blocks[b.ID] = b
		n.children[id] = append(n.children[id], b.ID)
		added = append(added, n.blockJSON(b))
	}
	if p := n.pages[id]; p != nil {
		p.Edited, p.EditedBy = at, g.Account
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "results": added, "next_cursor": nil, "has_more": false,
		"type": "block", "block": map[string]any{}})
}

func (n *Notion) listComments(w http.ResponseWriter, r *http.Request, g Grant) {
	q := r.URL.Query()
	id := notionID(q.Get("block_id"))
	if id == "" {
		notionErr(w, http.StatusBadRequest, "validation_error", "block_id should be a valid uuid.")
		return
	}
	var size any
	if s := q.Get("page_size"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil {
			notionErr(w, http.StatusBadRequest, "validation_error", "page_size should be a number.")
			return
		}
		size = float64(v)
	}
	ps, start, ok := pageArgs(w, size, q.Get("start_cursor"), q.Has("start_cursor"))
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.containerVisible(id, g) {
		notFound(w, id)
		return
	}
	var items []map[string]any
	for _, c := range n.comments {
		if c.Parent.ID == id {
			items = append(items, commentJSON(c))
		}
	}
	writeList(w, items, ps, start, "comment")
}

func (n *Notion) createComment(w http.ResponseWriter, r *http.Request, g Grant) {
	var body struct {
		Parent *struct {
			PageID string `json:"page_id"`
		} `json:"parent"`
		DiscussionID string `json:"discussion_id"`
		RichText     []struct {
			Text struct {
				Content string `json:"content"`
			} `json:"text"`
		} `json:"rich_text"`
	}
	if !decodeNotion(w, r, &body) {
		return
	}
	if (body.Parent == nil) == (body.DiscussionID == "") || len(body.RichText) == 0 || len(body.RichText) > 100 {
		notionErr(w, http.StatusBadRequest, "validation_error", "body failed validation: name a parent or a discussion_id, and rich_text.")
		return
	}
	var text strings.Builder
	for _, rt := range body.RichText {
		if len([]rune(rt.Text.Content)) > 2000 {
			notionErr(w, http.StatusBadRequest, "validation_error", "rich_text[].text.content.length should be ≤ `2000`.")
			return
		}
		text.WriteString(rt.Text.Content)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	c := NotionComment{ID: n.newID(), Text: text.String(), Author: g.Account, Created: n.now()}
	if body.Parent != nil {
		id := notionID(body.Parent.PageID)
		if id == "" || n.pages[id] == nil || !visible(g) || !n.pageVisible(n.pages[id]) {
			notFound(w, body.Parent.PageID)
			return
		}
		c.Parent, c.Discussion = NotionParent{"page_id", id}, n.newID()
	} else {
		d := notionID(body.DiscussionID)
		found := false
		for _, o := range n.comments {
			if o.Discussion == d && n.containerVisible(o.Parent.ID, g) {
				c.Parent, c.Discussion, found = o.Parent, d, true
				break
			}
		}
		if !found {
			notFound(w, body.DiscussionID)
			return
		}
	}
	n.comments = append(n.comments, c)
	writeJSON(w, http.StatusOK, commentJSON(c))
}

// --- JSON shapes ---

func richTextJSON(s string) []map[string]any {
	if s == "" {
		return []map[string]any{}
	}
	return []map[string]any{{"type": "text", "text": map[string]any{"content": s, "link": nil},
		"annotations": map[string]any{"bold": false, "italic": false, "strikethrough": false, "underline": false, "code": false, "color": "default"},
		"plain_text":  s, "href": nil}}
}

func userRef(id string) map[string]any { return map[string]any{"object": "user", "id": id} }

func parentJSON(p NotionParent) map[string]any {
	switch p.Type {
	case "workspace":
		return map[string]any{"type": "workspace", "workspace": true}
	default:
		return map[string]any{"type": p.Type, p.Type: p.ID}
	}
}

func (n *Notion) pageJSON(p *NotionPage) map[string]any {
	props := map[string]any{}
	if db := n.databases[p.Parent.ID]; p.Parent.Type == "database_id" && db != nil {
		for _, sp := range db.Props {
			props[sp.Name] = n.valueJSON(db, sp, p)
		}
	} else {
		props["title"] = map[string]any{"id": "title", "type": "title", "title": richTextJSON(p.Title)}
	}
	return map[string]any{
		"object": "page", "id": p.ID, "created_time": notionTime(p.Created), "last_edited_time": notionTime(p.Edited),
		"created_by": userRef(p.CreatedBy), "last_edited_by": userRef(p.EditedBy), "cover": nil, "icon": nil,
		"parent": parentJSON(p.Parent), "archived": p.InTrash, "in_trash": p.InTrash, "properties": props,
		"url": "https://www.notion.so/" + strings.ReplaceAll(p.ID, "-", ""), "public_url": nil,
	}
}

func (n *Notion) valueJSON(_ *NotionDatabase, sp NotionSchemaProp, p *NotionPage) map[string]any {
	v := p.Props[sp.Name]
	out := map[string]any{"id": sp.ID, "type": sp.Type}
	option := func(id string) any {
		for i, o := range sp.Options {
			if o[0] == id {
				return map[string]any{"id": o[0], "name": o[1], "color": []string{"gray", "blue", "green", "red"}[i%4]}
			}
		}
		return nil
	}
	switch sp.Type {
	case "title":
		out["title"] = richTextJSON(p.Title)
	case "rich_text":
		out["rich_text"] = richTextJSON(v.Text)
	case "status", "select":
		out[sp.Type] = option(v.Option)
	case "multi_select":
		opts := []any{}
		for _, o := range v.Options {
			if x := option(o); x != nil {
				opts = append(opts, x)
			}
		}
		out["multi_select"] = opts
	case "people":
		people := []any{}
		for _, u := range v.People {
			people = append(people, map[string]any{"object": "user", "id": u, "name": notionUserNames[u], "type": "person"})
		}
		out["people"] = people
	case "date":
		if v.Date == "" {
			out["date"] = nil
		} else {
			var end any
			if v.DateEnd != "" {
				end = v.DateEnd
			}
			out["date"] = map[string]any{"start": v.Date, "end": end, "time_zone": nil}
		}
	case "number":
		out["number"] = v.Number
	case "checkbox":
		out["checkbox"] = v.Checkbox
	case "url":
		if v.URL == "" {
			out["url"] = nil
		} else {
			out["url"] = v.URL
		}
	case "relation":
		refs := []any{}
		for _, id := range v.Relations {
			refs = append(refs, map[string]any{"id": id})
		}
		out["relation"], out["has_more"] = refs, false
	case "last_edited_time":
		out["last_edited_time"] = notionTime(p.Edited)
	case "files": // notion_files.go
		out["files"] = n.filesJSON(p.ID, sp.Name)
	case "unique_id":
		num := int64(0)
		for _, c := range p.ID {
			num = (num*31 + int64(c)) % 1000
		}
		out["unique_id"] = map[string]any{"prefix": "TSK", "number": num}
	}
	return out
}

func (n *Notion) databaseJSON(d *NotionDatabase) map[string]any {
	props := map[string]any{}
	for _, sp := range d.Props {
		p := map[string]any{"id": sp.ID, "name": sp.Name, "type": sp.Type}
		switch sp.Type {
		case "status", "select", "multi_select":
			var opts []map[string]any
			for _, o := range sp.Options {
				opts = append(opts, map[string]any{"id": o[0], "name": o[1], "color": "default"})
			}
			p[sp.Type] = map[string]any{"options": opts}
		case "relation":
			p["relation"] = map[string]any{"database_id": sp.Related, "type": "single_property", "single_property": map[string]any{}}
		default:
			p[sp.Type] = map[string]any{}
		}
		props[sp.Name] = p
	}
	return map[string]any{
		"object": "database", "id": d.ID, "title": richTextJSON(d.Title), "description": richTextJSON(d.Description),
		"properties": props, "parent": parentJSON(d.Parent), "url": "https://www.notion.so/" + strings.ReplaceAll(d.ID, "-", ""),
		"archived": false, "in_trash": false, "is_inline": false,
		"created_time": notionTime(d.Created), "last_edited_time": notionTime(d.Edited),
	}
}

func (n *Notion) blockJSON(b *NotionBlock) map[string]any {
	content := map[string]any{"rich_text": richTextJSON(b.Text), "color": "default"}
	if b.Type == "to_do" {
		content["checked"] = b.Checked
	}
	n.blockFileJSON(b, content) // notion_files.go
	return map[string]any{
		"object": "block", "id": b.ID, "parent": parentJSON(b.Parent), "type": b.Type,
		"created_time": notionTime(b.Created), "last_edited_time": notionTime(b.Edited),
		"created_by": userRef(b.EditedBy), "last_edited_by": userRef(b.EditedBy),
		"has_children": len(n.children[b.ID]) > 0, "archived": false, "in_trash": false, b.Type: content,
	}
}

// pageBlockJSON is a page as a block of its parent (a child_page block).
func (n *Notion) pageBlockJSON(p *NotionPage) map[string]any {
	return map[string]any{
		"object": "block", "id": p.ID, "parent": parentJSON(p.Parent), "type": "child_page",
		"created_time": notionTime(p.Created), "last_edited_time": notionTime(p.Edited),
		"created_by": userRef(p.CreatedBy), "last_edited_by": userRef(p.EditedBy),
		"has_children": len(n.children[p.ID]) > 0, "archived": p.InTrash, "in_trash": p.InTrash,
		"child_page": map[string]any{"title": p.Title},
	}
}

func commentJSON(c NotionComment) map[string]any {
	return map[string]any{
		"object": "comment", "id": c.ID, "parent": parentJSON(c.Parent), "discussion_id": c.Discussion,
		"created_time": notionTime(c.Created), "last_edited_time": notionTime(c.Created),
		"created_by": userRef(c.Author), "rich_text": richTextJSON(c.Text),
	}
}
