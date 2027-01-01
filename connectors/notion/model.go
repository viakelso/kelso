package notion

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// --- Notion's JSON (version 2022-06-28) ---

// nRef is a reference to an object by id (a user in created_by, a page in a relation).
type nRef struct {
	Object string `json:"object"`
	ID     string `json:"id"`
}

// nUser is a user object; name is present when the integration may read user information.
type nUser struct {
	Object string `json:"object"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Type   string `json:"type"`
}

// nParent is an object's parent.
type nParent struct {
	Type       string `json:"type"` // database_id, page_id, block_id, workspace
	DatabaseID string `json:"database_id"`
	PageID     string `json:"page_id"`
	BlockID    string `json:"block_id"`
}

// nRichText is one rich text element; only its plain text is used.
type nRichText struct {
	PlainText string `json:"plain_text"`
	Type      string `json:"type"`
	Mention   *struct {
		Type string `json:"type"`
	} `json:"mention"`
}

// inlineRefs counts the page and person mentions of a rich text: what Notion's page object carries at most
// maxPropertyRefs of in a title or rich text property.
func inlineRefs(rt []nRichText) int {
	n := 0
	for _, r := range rt {
		if r.Type == "mention" && r.Mention != nil && (r.Mention.Type == "page" || r.Mention.Type == "user") {
			n++
		}
	}
	return n
}

// nOption is a select, status or multi-select option.
type nOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// nDate is a date property value.
type nDate struct {
	Start    string  `json:"start"`
	End      *string `json:"end"`
	TimeZone *string `json:"time_zone"`
}

// nFormula is a formula property's computed value.
type nFormula struct {
	Type    string   `json:"type"`
	String  *string  `json:"string"`
	Number  *float64 `json:"number"`
	Boolean *bool    `json:"boolean"`
	Date    *nDate   `json:"date"`
}

// nPropValue is a page property value.
type nPropValue struct {
	ID             string      `json:"id"`
	Type           string      `json:"type"`
	Title          []nRichText `json:"title"`
	RichText       []nRichText `json:"rich_text"`
	Number         *float64    `json:"number"`
	Select         *nOption    `json:"select"`
	Status         *nOption    `json:"status"`
	MultiSelect    []nOption   `json:"multi_select"`
	Date           *nDate      `json:"date"`
	People         []nUser     `json:"people"`
	Checkbox       *bool       `json:"checkbox"`
	URL            *string     `json:"url"`
	Email          *string     `json:"email"`
	PhoneNumber    *string     `json:"phone_number"`
	Relation       []nRef      `json:"relation"`
	HasMore        bool        `json:"has_more"` // a relation with more references than the page read carries
	Formula        *nFormula   `json:"formula"`
	Files          []nFile     `json:"files"` // a files property (project_files.go)
	CreatedTime    string      `json:"created_time"`
	LastEditedTime string      `json:"last_edited_time"`
	CreatedBy      *nUser      `json:"created_by"`
	LastEditedBy   *nUser      `json:"last_edited_by"`
	UniqueID       *struct {
		Prefix *string `json:"prefix"`
		Number *int64  `json:"number"`
	} `json:"unique_id"`
}

// nPage is a page object.
type nPage struct {
	Object         string                `json:"object"`
	ID             string                `json:"id"`
	CreatedTime    string                `json:"created_time"`
	LastEditedTime string                `json:"last_edited_time"`
	CreatedBy      nRef                  `json:"created_by"`
	LastEditedBy   nRef                  `json:"last_edited_by"`
	Parent         nParent               `json:"parent"`
	Archived       bool                  `json:"archived"`
	InTrash        bool                  `json:"in_trash"`
	Properties     map[string]nPropValue `json:"properties"`
	URL            string                `json:"url"`
}

// nSchemaProp is a database property's definition.
type nSchemaProp struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Select *struct {
		Options []nOption `json:"options"`
	} `json:"select"`
	Status *struct {
		Options []nOption `json:"options"`
	} `json:"status"`
	MultiSelect *struct {
		Options []nOption `json:"options"`
	} `json:"multi_select"`
	Relation *struct {
		DatabaseID string `json:"database_id"`
	} `json:"relation"`
}

// options returns the property's options (select, status, multi-select), nil for other types.
func (p nSchemaProp) options() []nOption {
	switch {
	case p.Type == "select" && p.Select != nil:
		return p.Select.Options
	case p.Type == "status" && p.Status != nil:
		return p.Status.Options
	case p.Type == "multi_select" && p.MultiSelect != nil:
		return p.MultiSelect.Options
	}
	return nil
}

// nDatabase is a database object.
type nDatabase struct {
	Object         string                 `json:"object"`
	ID             string                 `json:"id"`
	Title          []nRichText            `json:"title"`
	Description    []nRichText            `json:"description"`
	Properties     map[string]nSchemaProp `json:"properties"`
	Parent         nParent                `json:"parent"`
	URL            string                 `json:"url"`
	Archived       bool                   `json:"archived"`
	InTrash        bool                   `json:"in_trash"`
	IsInline       bool                   `json:"is_inline"`
	CreatedTime    string                 `json:"created_time"`
	LastEditedTime string                 `json:"last_edited_time"`
}

// nList is a paginated list answer.
type nList[T any] struct {
	Object     string  `json:"object"`
	Results    []T     `json:"results"`
	NextCursor *string `json:"next_cursor"`
	HasMore    bool    `json:"has_more"`
}

// rest sets the page's state from has_more and next_cursor and returns its next: has_more without a cursor kelso can
// carry makes the page short (service_cap), not whole (kit.PageState.Rest).
func (l nList[T]) rest(st *kit.PageState) string {
	cursor := ""
	if l.NextCursor != nil {
		cursor = *l.NextCursor
	}
	return st.Rest(l.HasMore, cursor)
}

// nBlock is a block object; its type-specific content is under the key named by Type.
type nBlock struct {
	Object         string  `json:"object"`
	ID             string  `json:"id"`
	Type           string  `json:"type"`
	Parent         nParent `json:"parent"`
	HasChildren    bool    `json:"has_children"`
	Archived       bool    `json:"archived"`
	InTrash        bool    `json:"in_trash"`
	CreatedTime    string  `json:"created_time"`
	LastEditedTime string  `json:"last_edited_time"`
	LastEditedBy   nRef    `json:"last_edited_by"`
	content        nBlockContent
}

// nBlockContent is the part of a block's type-specific content that is projected.
type nBlockContent struct {
	RichText []nRichText `json:"rich_text"`
	Caption  []nRichText `json:"caption"`
	Title    string      `json:"title"` // child_page, child_database
	Checked  *bool       `json:"checked"`
	nFile                // a file, image, pdf, video or audio block's file (project_files.go)
}

// UnmarshalJSON decodes a block and the content under its type's key.
func (b *nBlock) UnmarshalJSON(data []byte) error {
	type plain nBlock
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*b = nBlock(p)
	if b.Type == "" {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if c, ok := raw[b.Type]; ok && len(c) > 0 && c[0] == '{' {
		if err := json.Unmarshal(c, &b.content); err != nil {
			return err
		}
	}
	return nil
}

// nComment is a comment object.
type nComment struct {
	Object         string      `json:"object"`
	ID             string      `json:"id"`
	Parent         nParent     `json:"parent"`
	DiscussionID   string      `json:"discussion_id"`
	CreatedTime    string      `json:"created_time"`
	LastEditedTime string      `json:"last_edited_time"`
	CreatedBy      nRef        `json:"created_by"`
	RichText       []nRichText `json:"rich_text"`
}

// --- projections ---

// Parent is where an object lives: type database, page, block or workspace, and the parent's id (none for the
// workspace).
type Parent struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

// idOnly returns s when it is an id in the canonical spelling, else "": ids the projections pass on are ids, never
// other service text.
func idOnly(s string) string {
	if isID(s) {
		return s
	}
	return ""
}

// pageURL returns a page's or database's Notion URL, or "" for anything but https://www.notion.so/… without spaces,
// control characters, quotes, angle brackets or backslashes.
func pageURL(s string) string {
	if !strings.HasPrefix(s, "https://www.notion.so/") || len(s) > 512 {
		return ""
	}
	for i := range len(s) {
		if c := s[i]; c <= 0x20 || c >= 0x7f || strings.IndexByte(`"<>\`+"`", c) >= 0 {
			return ""
		}
	}
	return s
}

func projectParent(p nParent) Parent {
	switch p.Type {
	case "database_id":
		return Parent{Type: "database", ID: idOnly(p.DatabaseID)}
	case "page_id":
		return Parent{Type: "page", ID: idOnly(p.PageID)}
	case "block_id":
		return Parent{Type: "block", ID: idOnly(p.BlockID)}
	case "workspace":
		return Parent{Type: "workspace"}
	}
	return Parent{Type: "unknown"}
}

// Person is a user a people property names.
type Person struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// Date is a date property value: start, and end for a range (ISO 8601 dates or date-times).
type Date struct {
	Start string `json:"start"`
	End   string `json:"end,omitempty"`
}

// Property is one property value of a page, with the value in the field its type uses: text (title, rich text, a
// formula's string, a unique id), number, checkbox, date, options (select, status, multi-select option names),
// people, relations (page ids), url, email, phone or time (created and last edited time). Types the projection
// doesn't read (rollups, files, buttons) carry only their name and type.
type Property struct {
	Name      string         `json:"name"`
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	Text      string         `json:"text,omitempty"`
	Number    *float64       `json:"number,omitempty"`
	Checkbox  *bool          `json:"checkbox,omitempty"`
	Date      *Date          `json:"date,omitempty"`
	Options   []string       `json:"options,omitempty"`
	People    []Person       `json:"people,omitempty"`
	Relations []string       `json:"relations,omitempty"`
	URL       string         `json:"url,omitempty"`
	Email     string         `json:"email,omitempty"`
	Phone     string         `json:"phone,omitempty"`
	Time      string         `json:"time,omitempty"`
	Files     []PropertyFile `json:"files,omitempty"` // a files property's files, by reference (project_files.go)
	// Truncated names relations, people or text (null) when the page read carries only the first of them: Notion
	// answers at most maxPropertyRefs references of a relation or people property, and of page and person mentions
	// in a title or rich text, in a page; it says has_more for a relation and nothing for the others, so a people
	// list or a text at the limit is named as possibly cut (09 Catalog conventions, cut lists).
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// maxPropertyRefs is how many references of a relation or people property, or page and person mentions of a title or
// rich text, Notion puts in a page object (its property value limits); past it, only the page-property endpoint has
// the rest.
const maxPropertyRefs = 25

// Page is a page: its title (the value of its title property), where it lives, when it was created and last
// edited and by whom (user ids), and its properties, sorted by name. archived is true for a page in the trash.
type Page struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	URL    string `json:"url,omitempty"`
	Parent Parent `json:"parent"`
	// Database is the id of the database the page is a row of, "" for a page outside any database: the scope
	// partition data rules and modes name a database by (field maps' scope.database).
	Database       string     `json:"database,omitempty"`
	CreatedTime    string     `json:"created_time"`
	LastEditedTime string     `json:"last_edited_time"`
	CreatedBy      string     `json:"created_by,omitempty" kelso:"view=standard"`
	LastEditedBy   string     `json:"last_edited_by,omitempty" kelso:"view=standard"`
	Archived       bool       `json:"archived,omitempty"`
	Properties     []Property `json:"properties,omitempty" kelso:"view=standard"`
}

// plain joins rich text to plain text.
func plain(rt []nRichText) string {
	var b strings.Builder
	for _, r := range rt {
		b.WriteString(r.PlainText)
	}
	return b.String()
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func projectDate(d *nDate) *Date {
	if d == nil || d.Start == "" {
		return nil
	}
	return &Date{Start: d.Start, End: deref(d.End)}
}

func optionNames(os []nOption) []string {
	if len(os) == 0 {
		return nil
	}
	out := make([]string, len(os))
	for i, o := range os {
		out[i] = o.Name
	}
	return out
}

// projectProperty projects one property value.
func projectProperty(name string, v nPropValue) Property {
	p := Property{Name: name, ID: v.ID, Type: v.Type}
	switch v.Type {
	case "title":
		p.Text = plain(v.Title)
		if inlineRefs(v.Title) >= maxPropertyRefs {
			p.Truncated.CutUnknown("text")
		}
	case "rich_text":
		p.Text = plain(v.RichText)
		if inlineRefs(v.RichText) >= maxPropertyRefs {
			p.Truncated.CutUnknown("text")
		}
	case "number":
		p.Number = v.Number
	case "select":
		if v.Select != nil {
			p.Options = []string{v.Select.Name}
		}
	case "status":
		if v.Status != nil {
			p.Options = []string{v.Status.Name}
		}
	case "multi_select":
		p.Options = optionNames(v.MultiSelect)
	case "date":
		p.Date = projectDate(v.Date)
	case "people":
		for _, u := range v.People {
			p.People = append(p.People, Person{ID: idOnly(u.ID), Name: u.Name})
		}
		if len(v.People) >= maxPropertyRefs {
			p.Truncated.CutUnknown("people")
		}
	case "checkbox":
		p.Checkbox = v.Checkbox
	case "url":
		p.URL = deref(v.URL)
	case "email":
		p.Email = deref(v.Email)
	case "phone_number":
		p.Phone = deref(v.PhoneNumber)
	case "relation":
		for _, r := range v.Relation {
			if id := idOnly(r.ID); id != "" {
				p.Relations = append(p.Relations, id)
			}
		}
		switch {
		case v.HasMore:
			p.Truncated.CutUnknown("relations")
		case len(p.Relations) < len(v.Relation):
			p.Truncated.Cut("relations", len(v.Relation)) // a relation without a usable id
		}
	case "created_time":
		p.Time = v.CreatedTime
	case "last_edited_time":
		p.Time = v.LastEditedTime
	case "created_by":
		if v.CreatedBy != nil {
			p.People = []Person{{ID: idOnly(v.CreatedBy.ID), Name: v.CreatedBy.Name}}
		}
	case "last_edited_by":
		if v.LastEditedBy != nil {
			p.People = []Person{{ID: idOnly(v.LastEditedBy.ID), Name: v.LastEditedBy.Name}}
		}
	case "unique_id":
		if v.UniqueID != nil && v.UniqueID.Number != nil {
			p.Text = strconv.FormatInt(*v.UniqueID.Number, 10)
			if pre := deref(v.UniqueID.Prefix); pre != "" {
				p.Text = pre + "-" + p.Text
			}
		}
	case "formula":
		if f := v.Formula; f != nil {
			switch f.Type {
			case "string":
				p.Text = deref(f.String)
			case "number":
				p.Number = f.Number
			case "boolean":
				p.Checkbox = f.Boolean
			case "date":
				p.Date = projectDate(f.Date)
			}
		}
	}
	return p
}

// pageTitle returns the text of a page's title property.
// pageTitle returns the title property's text. A page has one; should a response carry several, the lexically
// first name wins, so the title doesn't change from call to call.
func pageTitle(props map[string]nPropValue) string {
	names := make([]string, 0, 1)
	for n, v := range props {
		if v.Type == "title" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return plain(props[slices.Min(names)].Title)
}

// projectPage projects a page with its properties, sorted by name.
func projectPage(p nPage) Page {
	out := Page{
		ID: p.ID, Title: pageTitle(p.Properties), URL: pageURL(p.URL), Parent: projectParent(p.Parent),
		CreatedTime: p.CreatedTime, LastEditedTime: p.LastEditedTime,
		CreatedBy: idOnly(p.CreatedBy.ID), LastEditedBy: idOnly(p.LastEditedBy.ID),
		Archived: p.Archived || p.InTrash,
	}
	if out.Parent.Type == "database" {
		out.Database = out.Parent.ID
	}
	names := make([]string, 0, len(p.Properties))
	for n := range p.Properties {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		out.Properties = append(out.Properties, projectProperty(n, p.Properties[n]))
	}
	propertyFiles(&out, p) // files properties as file references (project_files.go)
	return out
}

// SchemaProperty is a database property's definition: its name, id, type, for select, status and multi-select
// properties the names of its options, and for a relation the database whose pages it links to.
type SchemaProperty struct {
	Name     string   `json:"name"`
	ID       string   `json:"id"`
	Type     string   `json:"type"`
	Options  []string `json:"options,omitempty"`
	Database string   `json:"database,omitempty"`
}

// Database is a database: its title, description, where it lives and its properties, sorted by name.
type Database struct {
	ID             string           `json:"id"`
	Title          string           `json:"title"`
	URL            string           `json:"url,omitempty"`
	Parent         Parent           `json:"parent"`
	CreatedTime    string           `json:"created_time"`
	LastEditedTime string           `json:"last_edited_time"`
	Archived       bool             `json:"archived,omitempty"`
	Description    string           `json:"description,omitempty" kelso:"view=standard"`
	Inline         bool             `json:"inline,omitempty" kelso:"view=full"`
	Properties     []SchemaProperty `json:"properties,omitempty" kelso:"view=standard"`
}

// projectDatabase projects a database with its properties, sorted by name.
func projectDatabase(d nDatabase) Database {
	out := Database{
		ID: d.ID, Title: plain(d.Title), URL: pageURL(d.URL), Parent: projectParent(d.Parent),
		CreatedTime: d.CreatedTime, LastEditedTime: d.LastEditedTime, Archived: d.Archived || d.InTrash,
		Description: plain(d.Description), Inline: d.IsInline,
	}
	keys := make([]string, 0, len(d.Properties))
	for k := range d.Properties {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		p := d.Properties[k]
		name := p.Name
		if name == "" {
			name = k
		}
		sp := SchemaProperty{Name: name, ID: p.ID, Type: p.Type, Options: optionNames(p.options())}
		if p.Type == "relation" && p.Relation != nil {
			sp.Database = idOnly(p.Relation.DatabaseID)
		}
		out.Properties = append(out.Properties, sp)
	}
	return out
}

// Block is one block of a page's content: its type (paragraph, heading_1, to_do, child_page, …), its text (rich
// text, a caption, or a child page's title), whether a to-do is checked, and whether it has children
// (notion.block.list with block lists them).
type Block struct {
	ID             string   `json:"id"`
	Type           string   `json:"type"`
	Text           string   `json:"text,omitempty"`
	Checked        *bool    `json:"checked,omitempty"`
	HasChildren    bool     `json:"has_children,omitempty"`
	Archived       bool     `json:"archived,omitempty"`
	CreatedTime    string   `json:"created_time,omitempty" kelso:"view=standard"`
	LastEditedTime string   `json:"last_edited_time,omitempty"`
	LastEditedBy   string   `json:"last_edited_by,omitempty" kelso:"view=standard"`
	File           *FileRef `json:"file,omitempty"` // a file block's file, by reference (project_files.go)
}

func projectBlock(b nBlock) Block {
	text := plain(b.content.RichText)
	if text == "" {
		text = b.content.Title
	}
	if text == "" {
		text = plain(b.content.Caption)
	}
	out := Block{
		ID: b.ID, Type: b.Type, Text: text, HasChildren: b.HasChildren, Archived: b.Archived || b.InTrash,
		CreatedTime: b.CreatedTime, LastEditedTime: b.LastEditedTime, LastEditedBy: idOnly(b.LastEditedBy.ID),
	}
	if b.Type == "to_do" {
		out.Checked = b.content.Checked
	}
	return out
}

// Comment is a comment: its discussion (a page's top-level comments each start one; replies share it), its text,
// its author's user id and its parent (the page, or the block an inline comment is on).
type Comment struct {
	ID             string `json:"id"`
	Discussion     string `json:"discussion"`
	Text           string `json:"text"`
	Author         string `json:"author,omitempty"`
	CreatedTime    string `json:"created_time"`
	LastEditedTime string `json:"last_edited_time,omitempty" kelso:"view=standard"`
	Parent         Parent `json:"parent"`
}

func projectComment(c nComment) Comment {
	return Comment{
		ID: c.ID, Discussion: idOnly(c.DiscussionID), Text: plain(c.RichText), Author: idOnly(c.CreatedBy.ID),
		CreatedTime: c.CreatedTime, LastEditedTime: c.LastEditedTime, Parent: projectParent(c.Parent),
	}
}

// --- preview text ---

// Preview text bounds, in characters.
const (
	maxPreviewName = 64
)

// untrusted renders service text for a preview: valid UTF-8, at most maxChars characters, quoted with Go escapes so
// newlines and control characters can't forge preview lines.
func untrusted(s string, maxChars int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if utf8.RuneCountInString(s) > maxChars {
		s = string([]rune(s)[:maxChars]) + "…"
	}
	return strconv.Quote(s)
}
