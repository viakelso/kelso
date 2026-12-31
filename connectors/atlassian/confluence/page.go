package confluence

import (
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the account's time zone (since) is read the same on every host

	"viakelso.com/kelso/connectors/kit"
)

// --- pages ---

// Page is the projection of a page. Version is the number atlassian.confluence.page.update takes; Body is the page in
// Confluence's storage format (XHTML), on standard and full. AuthorID (who created the page) and UpdatedByID (who
// made its current version) are bare account ids: v2 names no display names. As in Jira's projections, a <role>_id
// field is a bare account id and a <role> field a User (id and display name).
type Page struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	SpaceID     string   `json:"space_id"`
	ParentID    string   `json:"parent_id,omitempty"`
	Status      string   `json:"status,omitempty"`
	Version     int      `json:"version"`
	Updated     string   `json:"updated,omitempty"`
	UpdatedByID string   `json:"updated_by_id,omitempty" kelso:"view=standard"`
	AuthorID    string   `json:"author_id,omitempty" kelso:"view=standard"`
	Created     string   `json:"created,omitempty" kelso:"view=standard"`
	Body        string   `json:"body,omitempty" kelso:"view=standard"`
	Labels      []string `json:"labels,omitempty" kelso:"view=full"`
	URL         string   `json:"url,omitempty" kelso:"view=full"`
	// Truncated names labels (null) when Confluence answered only the first of them: the page read's labels say
	// meta.hasMore and not how many there are (09 Catalog conventions, cut lists).
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

type jVersion struct {
	Number    int    `json:"number"`
	CreatedAt string `json:"createdAt"`
	AuthorID  string `json:"authorId"`
}

type jBody struct {
	Storage *struct {
		Value string `json:"value"`
	} `json:"storage"`
}

func (b *jBody) storage() string {
	if b == nil || b.Storage == nil {
		return ""
	}
	return b.Storage.Value
}

type jPage struct {
	ID        string   `json:"id"`
	Status    string   `json:"status"`
	Title     string   `json:"title"`
	SpaceID   string   `json:"spaceId"`
	ParentID  *string  `json:"parentId"`
	AuthorID  string   `json:"authorId"`
	CreatedAt string   `json:"createdAt"`
	Version   jVersion `json:"version"`
	Body      *jBody   `json:"body"`
	Labels    *struct {
		Results []struct {
			Name string `json:"name"`
		} `json:"results"`
		Meta struct {
			HasMore bool `json:"hasMore"`
		} `json:"meta"`
	} `json:"labels"`
	Links struct {
		WebUI string `json:"webui"`
	} `json:"_links"`
}

func projectPage(p jPage, host string) Page {
	out := Page{ID: p.ID, Title: p.Title, SpaceID: p.SpaceID, Status: p.Status, Version: p.Version.Number,
		Updated: p.Version.CreatedAt, UpdatedByID: p.Version.AuthorID, AuthorID: p.AuthorID, Created: p.CreatedAt,
		Body: p.Body.storage(), URL: siteURL(host, p.Links.WebUI)}
	if p.ParentID != nil {
		out.ParentID = *p.ParentID
	}
	if p.Labels != nil {
		for _, l := range p.Labels.Results {
			out.Labels = append(out.Labels, l.Name)
		}
		if p.Labels.Meta.HasMore {
			out.Truncated.CutUnknown("labels")
		}
	}
	return out
}

// PageGetIn reads a page.
type PageGetIn struct {
	PageRef
	kit.View
}

// PageGet reads one page of a space, with its body in storage format (standard and full) and its labels (full). A
// page outside the space is not_found.
var PageGet = kit.Op[PageGetIn, Page]{
	ID: "atlassian.confluence.page.get", Version: 1, Title: "Get a page", Summary: "Read Confluence page {page} in space {space}",
	Targets: pageTargets,
	Run: func(ctx kit.Ctx, in PageGetIn) (Page, error) {
		if err := cloudOnly(ctx); err != nil {
			return Page{}, err
		}
		p, err := getPage(ctx, in.PageRef, in.Fields)
		if err != nil {
			return Page{}, err
		}
		return projectPage(p, ctx.Connection().Config["host"]), nil
	},
}

// getPage reads a page at a view (the body on standard and full, the labels on full) and checks that it is in ref's
// space.
func getPage(ctx kit.Ctx, ref PageRef, fields kit.Fields) (jPage, error) {
	opts := []kit.RequestOption{kit.Path(ref.Page)}
	if fields != kit.FieldsMinimal {
		opts = append(opts, kit.Query("body-format", "storage"))
	}
	if fields == kit.FieldsFull {
		opts = append(opts, kit.Query("include-labels", true))
	}
	var p jPage
	if err := do(ctx, request(ctx, "GET", "/pages/{page}", opts...), &p); err != nil {
		return jPage{}, err
	}
	if p.ID != ref.Page || p.SpaceID != ref.Space {
		return jPage{}, notInSpace()
	}
	return p, nil
}

// --- atlassian.confluence.page.search ---

// PageSearchIn searches pages. Every value is a value, never CQL: kelso quotes and escapes it, or it is one of a fixed
// set (involvement) or a fixed pattern (since).
type PageSearchIn struct {
	kit.PageInput
	Space       string `json:"space,omitempty" kelso:"summary,target" doc:"Space id (numeric, as atlassian.confluence.space.list returns it). Without it the search spans every space the account can view." jsonschema:"minLength=1,maxLength=19,pattern=^[1-9][0-9]*$"`
	Involvement string `json:"involvement,omitempty" kelso:"summary" doc:"Only pages the account is involved in: mentioned (a page mentions the account), creator (the account created the page) or contributor (the account created or edited it)." jsonschema:"enum=mentioned|creator|contributor"`
	Since       string `json:"since,omitempty" kelso:"summary" doc:"Only pages last modified at or after this time (RFC 3339, UTC: 2026-01-15T09:30:00Z), to the minute (the minute it falls in counts). Needs the account's time zone, which Confluence reads dates in; a profile that hides it can't search by since." jsonschema:"pattern=^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"`
	Text        string `json:"text,omitempty" kelso:"summary_trim=60,free_text" doc:"Words to find in a page's title or body (Confluence's text search)." jsonschema:"maxLength=500"`
	Title       string `json:"title,omitempty" kelso:"summary_trim=60,free_text" doc:"Words to find in a page's title." jsonschema:"maxLength=255"`
	Label       string `json:"label,omitempty" kelso:"summary" doc:"A label the page carries (exact, without spaces)." jsonschema:"maxLength=255,pattern=^[^\\s]+$"`
	kit.View
}

// User is a person as Confluence's v1 API names them: the Atlassian account id and the display name Confluence
// returns (which the person's profile visibility may hide or replace).
type User struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// PageHit is one search result. Author is who created the page (Created); UpdatedBy who made its current version
// (Updated).
type PageHit struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	SpaceID   string `json:"space_id"`
	SpaceKey  string `json:"space_key,omitempty"`
	Version   int    `json:"version,omitempty"`
	Updated   string `json:"updated,omitempty" kelso:"view=standard"`
	UpdatedBy *User  `json:"updated_by,omitempty" kelso:"view=standard"`
	Author    *User  `json:"author,omitempty" kelso:"view=standard"`
	Created   string `json:"created,omitempty" kelso:"view=standard"`
	URL       string `json:"url,omitempty" kelso:"view=full"`
}

// jUser is a v1 user object. TimeZone is the account's configured time zone (an IANA name), which /user/current
// answers unless the profile's privacy setting hides it (null).
type jUser struct {
	AccountID   string  `json:"accountId"`
	DisplayName string  `json:"displayName"`
	TimeZone    *string `json:"timeZone"`
}

func projectUser(u *jUser) *User {
	if u == nil || u.AccountID == "" {
		return nil
	}
	return &User{ID: u.AccountID, Name: u.DisplayName}
}

type jSearchPage struct {
	Results []struct {
		ID     string `json:"id"`
		Type   string `json:"type"`
		Status string `json:"status"`
		Title  string `json:"title"`
		Space  *struct {
			ID  jID    `json:"id"`
			Key string `json:"key"`
		} `json:"space"`
		Version *struct {
			Number int    `json:"number"`
			When   string `json:"when"`
			By     *jUser `json:"by"`
		} `json:"version"`
		History *struct {
			CreatedBy   *jUser `json:"createdBy"`
			CreatedDate string `json:"createdDate"`
		} `json:"history"`
		Links struct {
			WebUI string `json:"webui"`
		} `json:"_links"`
	} `json:"results"`
	Links links `json:"_links"`
}

// Fixed refusals of a search.
var (
	errSearchUnbounded   = invalid("name a space, an involvement, a since time, text, a title or a label")
	errSearchInvolvement = invalid("involvement: mentioned, creator or contributor")
	errSearchSince       = invalid("since: a UTC time such as 2026-01-15T09:30:00Z")
	errSearchTimeZone    = invalid("since needs the account's time zone, which Confluence reads CQL dates in, and it doesn't " +
		"return one for this account (the profile's privacy setting hides it, or it isn't a known zone); search without since")
)

// Involvements are the account's relations to a page a search may select by: a fixed set, each rendered to a fixed
// CQL clause on Confluence's user fields with currentUser() (the account the request is authenticated as), so policy
// sees one of three words and no CQL from a caller reaches the query. The names follow atlassian.jira.issue.search's
// involvement.
const (
	InvolvementMentioned   = "mentioned"
	InvolvementCreator     = "creator"
	InvolvementContributor = "contributor"
)

// involvementCQL is each involvement's CQL clause: CQL's mention (content that mentions the user), creator (content
// the user created) and contributor (content the user created or edited).
var involvementCQL = map[string]string{
	InvolvementMentioned:   "mention = currentUser()",
	InvolvementCreator:     "creator = currentUser()",
	InvolvementContributor: "contributor = currentUser()",
}

// cqlString quotes a value for CQL: double quotes, with backslashes and double quotes escaped.
func cqlString(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

// cqlDateLayout is the CQL date form the since clause sends ("yyyy-MM-dd HH:mm"), which Confluence reads in the
// account's configured time zone.
const cqlDateLayout = "2006-01-02 15:04"

// parseSince parses a since input: YYYY-MM-DDTHH:MM:SSZ only.
func parseSince(since string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, since)
	if err != nil || len(since) != len("2006-01-02T15:04:05Z") || !strings.HasSuffix(since, "Z") {
		return time.Time{}, false
	}
	return t, true
}

// Cutoff returns the CQL date for a since time in the account's zone: the latest wall-clock minute every reading of
// which is at or before since, so the search is never narrower than asked. Usually that is since's own minute in the
// zone; in a repeated hour (a fall-back change), where Confluence could read the wall time at its later offset, it
// steps back by the zone's shift.
func Cutoff(since time.Time, loc *time.Location) string {
	l := since.In(loc)
	wall := time.Date(l.Year(), l.Month(), l.Day(), l.Hour(), l.Minute(), 0, 0, time.UTC)
	// One step back clears a repeated hour; the bound only guards against a zone table no real zone has.
	for range 4 {
		latest, ok := latestReading(wall, loc)
		if !ok || !latest.After(since) {
			break
		}
		wall = wall.Add(-latest.Sub(since)).Truncate(time.Minute)
	}
	return wall.Format(cqlDateLayout)
}

// latestReading returns the latest instant whose wall clock in loc is wall (wall's fields read as a local time):
// a time in a repeated hour has two. ok is false for a wall time loc skips.
func latestReading(wall time.Time, loc *time.Location) (time.Time, bool) {
	var latest time.Time
	found := false
	// The offsets in force a day either side cover any change of offset at wall (zones change at most a few hours).
	for _, probe := range []time.Duration{-24 * time.Hour, 0, 24 * time.Hour} {
		_, off := wall.Add(probe).In(loc).Zone()
		t := wall.Add(-time.Duration(off) * time.Second)
		l := t.In(loc)
		if l.Year() == wall.Year() && l.YearDay() == wall.YearDay() && l.Hour() == wall.Hour() && l.Minute() == wall.Minute() &&
			(!found || t.After(latest)) {
			latest, found = t, true
		}
	}
	return latest, found
}

// BuildCQL builds a search's CQL from its fields: pages only, the space by id when set, the involvement's fixed
// clause, lastmodified at or after the cutoff (the since time as a date in the account's zone, Cutoff), then text,
// title and label, newest first. Values are quoted (cqlString); nothing of the caller's is CQL. An unknown
// involvement is errSearchInvolvement; a cutoff that isn't a CQL date, or one without since (or since without one),
// is errSearchSince: never a broader search than asked.
func BuildCQL(in PageSearchIn, cutoff string) (string, error) {
	parts := []string{"type = page"}
	if in.Space != "" {
		parts = append(parts, "space.id = "+in.Space)
	}
	if in.Involvement != "" {
		f, ok := involvementCQL[in.Involvement]
		if !ok {
			return "", errSearchInvolvement
		}
		parts = append(parts, f)
	}
	if (in.Since == "") != (cutoff == "") {
		return "", errSearchSince
	}
	if cutoff != "" {
		if _, err := time.Parse(cqlDateLayout, cutoff); err != nil {
			return "", errSearchSince
		}
		parts = append(parts, "lastmodified >= "+cqlString(cutoff))
	}
	if in.Text != "" {
		parts = append(parts, "text ~ "+cqlString(in.Text))
	}
	if in.Title != "" {
		parts = append(parts, "title ~ "+cqlString(in.Title))
	}
	if in.Label != "" {
		parts = append(parts, "label = "+cqlString(in.Label))
	}
	return strings.Join(parts, " AND ") + " ORDER BY lastmodified DESC", nil
}

// checkSearch refuses a search before any request: nothing to search by, an unknown involvement, a malformed since.
func checkSearch(in PageSearchIn) error {
	if in.Space == "" && in.Involvement == "" && in.Since == "" && strings.TrimSpace(in.Text) == "" &&
		strings.TrimSpace(in.Title) == "" && in.Label == "" {
		return errSearchUnbounded
	}
	if _, ok := involvementCQL[in.Involvement]; in.Involvement != "" && !ok {
		return errSearchInvolvement
	}
	if _, ok := parseSince(in.Since); in.Since != "" && !ok {
		return errSearchSince
	}
	return nil
}

// sinceCutoff resolves a since search's cutoff on its first page: the account's time zone from v1's /user/current,
// then Cutoff. A zone Confluence doesn't return, or one Go doesn't know, is errSearchTimeZone.
func sinceCutoff(ctx kit.Ctx, since string) (string, error) {
	t, ok := parseSince(since)
	if !ok {
		return "", errSearchSince
	}
	var me jUser
	if err := do(ctx, request(ctx, "GET", "/user/current"), &me); err != nil {
		return "", err
	}
	if me.TimeZone == nil || *me.TimeZone == "" {
		return "", errSearchTimeZone
	}
	loc, err := time.LoadLocation(*me.TimeZone)
	if err != nil {
		return "", errSearchTimeZone
	}
	return Cutoff(t, loc), nil
}

// A since search's cursor is the op's own: the cutoff its first page resolved, cursorSep, and Confluence's cursor, so
// every page sends the same CQL without reading the time zone again. The kit seals it with the op's arguments, so a
// caller can neither forge the cutoff nor carry it to another search.
const cursorSep = "|"

// splitCursor splits a since search's cursor into the cutoff and Confluence's cursor.
func splitCursor(c string) (cutoff, service string, ok bool) {
	cutoff, service, ok = strings.Cut(c, cursorSep)
	if _, err := time.Parse(cqlDateLayout, cutoff); !ok || err != nil || service == "" {
		return "", "", false
	}
	return cutoff, service, true
}

// PageSearch searches pages with CQL kelso builds (BuildCQL), on Confluence's v1 content search (v2 has no CQL),
// expanding each result's space, version (number, time and who made it) and, above minimal, history (who created
// it, and when). An involvement is the account's relation to the page (involvementCQL). A since search's first page
// reads the account's time zone (v1 GET /user/current) and sends since as an absolute date in it (Cutoff), the CQL
// form Atlassian documents for lastmodified; its later pages carry that date in the op's cursor (splitCursor), so
// every page sends the same CQL with Confluence's cursor. An item outside the named space, or not a page, is
// withheld and counted in omitted.
var PageSearch = kit.Op[PageSearchIn, kit.Page[PageHit]]{
	ID: "atlassian.confluence.page.search", Version: 1, Title: "Search pages",
	Summary: `Search Confluence pages[ in space {space}][, involvement {involvement}][, modified since {since}][, text "{text|trim:60}"][, title "{title|trim:60}"][, label {label}]`,
	Targets: spaceTargets,
	Run: func(ctx kit.Ctx, in PageSearchIn) (kit.Page[PageHit], error) {
		if err := cloudOnly(ctx); err != nil {
			return kit.Page[PageHit]{}, err
		}
		if err := checkSearch(in); err != nil {
			return kit.Page[PageHit]{}, err
		}
		cutoff, cursor := "", in.Cursor
		if in.Since != "" {
			var err error
			if in.Cursor != "" {
				var ok bool
				if cutoff, cursor, ok = splitCursor(in.Cursor); !ok {
					return kit.Page[PageHit]{}, kit.ErrCursorInvalid
				}
			} else if cutoff, err = sinceCutoff(ctx, in.Since); err != nil {
				return kit.Page[PageHit]{}, err
			}
		}
		cql, err := BuildCQL(in, cutoff)
		if err != nil {
			return kit.Page[PageHit]{}, err
		}
		expand := "space,version,history"
		if in.Fields == kit.FieldsMinimal {
			expand = "space,version" // minimal shows no author, updater or times
		}
		var raw jSearchPage
		err = do(ctx, request(ctx, "GET", "/content/search", kit.Query("cql", cql),
			kit.Query("limit", pageLimit(in.Limit)), kit.QueryIf("cursor", cursor), kit.Query("expand", expand)), &raw)
		if err != nil {
			return kit.Page[PageHit]{}, err
		}
		host := ctx.Connection().Config["host"]
		page := kit.Page[PageHit]{Items: make([]PageHit, 0, len(raw.Results)), Complete: true}
		for _, r := range raw.Results {
			if r.Type != "page" || r.Space == nil || (in.Space != "" && string(r.Space.ID) != in.Space) {
				page.Withhold()
				continue
			}
			if _, err := canonicalID(r.ID); err != nil {
				page.Withhold()
				continue
			}
			h := PageHit{ID: r.ID, Title: r.Title, SpaceID: string(r.Space.ID), SpaceKey: r.Space.Key, URL: siteURL(host, r.Links.WebUI)}
			if r.Version != nil {
				h.Version, h.Updated, h.UpdatedBy = r.Version.Number, r.Version.When, projectUser(r.Version.By)
			}
			if r.History != nil {
				h.Author, h.Created = projectUser(r.History.CreatedBy), r.History.CreatedDate
			}
			page.Items = append(page.Items, h)
		}
		if page.Next, err = cursorOf(raw.Links.Next); err != nil {
			return kit.Page[PageHit]{}, err
		}
		if page.Next != "" && cutoff != "" {
			if page.Next = cutoff + cursorSep + page.Next; len(page.Next) > kit.MaxServiceCursorLen {
				return kit.Page[PageHit]{}, kit.ErrCursorInvalid
			}
		}
		return page, nil
	},
}

// jID is an id Confluence's v1 API sends as a number or a string.
type jID string

func (i *jID) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "null" {
		s = ""
	}
	if s != "" {
		if _, err := strconv.ParseUint(s, 10, 64); err != nil {
			s = "" // not an id: the item is withheld
		}
	}
	*i = jID(s)
	return nil
}

// --- atlassian.confluence.page.children.list ---

// PageChildrenIn lists a page's child pages.
type PageChildrenIn struct {
	kit.PageInput
	PageRef
}

// ChildPage is one child page.
type ChildPage struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Status   string `json:"status,omitempty"`
	Position int    `json:"position"`
}

// Children is a page of one page's child pages in its space. A child Confluence answers in another space is
// withheld and counted in omitted.
type Children struct {
	SpaceID string      `json:"space_id"`
	PageID  string      `json:"page_id"`
	Items   []ChildPage `json:"items"`
	Next    string      `json:"next,omitempty"`
	kit.PageState
}

// PageChildren lists the child pages of a page in a space (after the space check).
var PageChildren = kit.Op[PageChildrenIn, Children]{
	ID: "atlassian.confluence.page.children.list", Version: 1, Title: "List a page's child pages",
	Summary: "List the child pages of Confluence page {page} in space {space}",
	Targets: pageTargets,
	Run: func(ctx kit.Ctx, in PageChildrenIn) (Children, error) {
		if err := cloudOnly(ctx); err != nil {
			return Children{}, err
		}
		if _, err := getPage(ctx, in.PageRef, kit.FieldsMinimal); err != nil {
			return Children{}, err
		}
		var raw struct {
			Results []struct {
				ID            string `json:"id"`
				Status        string `json:"status"`
				Title         string `json:"title"`
				SpaceID       string `json:"spaceId"`
				ChildPosition int    `json:"childPosition"`
			} `json:"results"`
			Links links `json:"_links"`
		}
		err := do(ctx, request(ctx, "GET", "/pages/{page}/children", kit.Path(in.Page), kit.Query("limit", pageLimit(in.Limit)),
			kit.QueryIf("cursor", in.Cursor)), &raw)
		if err != nil {
			return Children{}, err
		}
		out := Children{SpaceID: in.Space, PageID: in.Page, Items: make([]ChildPage, 0, len(raw.Results)), Complete: true}
		for _, r := range raw.Results {
			if _, err := canonicalID(r.ID); err != nil || r.SpaceID != in.Space {
				out.Withhold()
				continue
			}
			out.Items = append(out.Items, ChildPage{ID: r.ID, Title: r.Title, Status: r.Status, Position: r.ChildPosition})
		}
		if out.Next, err = cursorOf(raw.Links.Next); err != nil {
			return Children{}, err
		}
		return out, nil
	},
}

// --- atlassian.confluence.page.comment.list ---

// PageCommentListIn lists a page's footer comments.
type PageCommentListIn struct {
	kit.PageInput
	PageRef
}

// Comment is a footer comment. Body is in storage format; AuthorID the Atlassian account id of its author.
type Comment struct {
	ID       string `json:"id"`
	AuthorID string `json:"author_id,omitempty"`
	Created  string `json:"created,omitempty"`
	Version  int    `json:"version,omitempty"`
	Body     string `json:"body"`
}

// Comments is a page of one page's footer comments. A comment Confluence answers for another page is withheld and
// counted in omitted.
type Comments struct {
	SpaceID string    `json:"space_id"`
	PageID  string    `json:"page_id"`
	Items   []Comment `json:"items"`
	Next    string    `json:"next,omitempty"`
	kit.PageState
}

type jComment struct {
	ID      string   `json:"id"`
	PageID  string   `json:"pageId"`
	Version jVersion `json:"version"`
	Body    *jBody   `json:"body"`
}

func projectComment(c jComment) Comment {
	return Comment{ID: c.ID, AuthorID: c.Version.AuthorID, Created: c.Version.CreatedAt, Version: c.Version.Number,
		Body: c.Body.storage()}
}

// PageCommentList lists the footer comments of a page in a space (after the space check), oldest first.
var PageCommentList = kit.Op[PageCommentListIn, Comments]{
	ID: "atlassian.confluence.page.comment.list", Version: 1, Title: "List comments on a page",
	Summary: "List comments on Confluence page {page} in space {space}",
	Targets: pageTargets,
	Run: func(ctx kit.Ctx, in PageCommentListIn) (Comments, error) {
		if err := cloudOnly(ctx); err != nil {
			return Comments{}, err
		}
		if _, err := getPage(ctx, in.PageRef, kit.FieldsMinimal); err != nil {
			return Comments{}, err
		}
		var raw struct {
			Results []jComment `json:"results"`
			Links   links      `json:"_links"`
		}
		err := do(ctx, request(ctx, "GET", "/pages/{page}/footer-comments", kit.Path(in.Page), kit.Query("body-format", "storage"),
			kit.Query("limit", pageLimit(in.Limit)), kit.QueryIf("cursor", in.Cursor)), &raw)
		if err != nil {
			return Comments{}, err
		}
		out := Comments{SpaceID: in.Space, PageID: in.Page, Items: make([]Comment, 0, len(raw.Results)), Complete: true}
		for _, c := range raw.Results {
			if c.PageID != "" && c.PageID != in.Page {
				out.Withhold()
				continue
			}
			out.Items = append(out.Items, projectComment(c))
		}
		if out.Next, err = cursorOf(raw.Links.Next); err != nil {
			return Comments{}, err
		}
		return out, nil
	},
}
