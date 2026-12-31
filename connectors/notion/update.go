package notion

import (
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// --- notion.page.update (09 Field updates) ---

// maxRichText is how many rich text objects Notion takes in one title or rich text property value (its request
// limit); richText cuts text into objects of at most chunkRunes runes.
const maxRichText = 100

// PageUpdateIn sets a page's property values.
type PageUpdateIn struct {
	PageRef
	Fields      map[string]json.RawMessage `json:"fields" kelso:"free_text" doc:"The properties to set, each by its name or its id (as notion.page.get lists them), with a plain value by the property's type: title, rich_text, url, email, phone_number: text; number: a number; checkbox: true or false; select, status: an option's name; multi_select: option names (the whole set); date: \"2026-12-31\", a date-time, or {\"start\": …, \"end\": …}; people: user ids; relation: page ids (the whole list). Options must exist in the database: none is created. null clears a property (not a checkbox). Computed properties (formula, rollup, created_time, unique_id, …) and files can't be set."`
	IfUpdatedAt string                     `json:"if_updated_at" kelso:"summary" doc:"The page's last_edited_time as you read it, required: the approval statement carries it, and the update is refused with conflict, nothing sent, if the page changed since (unless every property already has its value: then nothing is sent and the update succeeds). Notion keeps that time to the minute, so a change within the minute of your read isn't seen." jsonschema:"minLength=1,maxLength=64"`
}

// PageUpdateResult is the page after an update and the properties it changed.
type PageUpdateResult struct {
	Page Page `json:"page"`
	// Changed are the properties sent and applied, each by the name or id the caller sent, sorted; empty when every
	// property already had its value and nothing was sent.
	Changed []string `json:"changed"`
	// NotApplied are the properties sent, named the same way, that the page as Notion answered the write doesn't hold: Notion
	// leaves out of a relation, without an error, a page that isn't in the database the relation links to.
	NotApplied []string `json:"not_applied,omitempty"`
}

// propUpdate is one property of an update, resolved against the page and its database.
type propUpdate struct {
	key  string // the fields member that names the property
	cur  Property
	send any // the property value Notion takes
	// before and after render the value now and the new value; known is false when the page read carries only
	// part of the value (a cut relation, people list or text), so it can't be compared and is always sent.
	before, after string
	known, same   bool
	// ids are a people or relation property's new ids, have its ids now: the preview names them.
	ids, have []string
}

// optionsFunc returns a property's options in the page's database (by the property's id): names, and ids where the
// read has them.
type optionsFunc func(propID string) ([]nOption, error)

// planPageUpdate resolves an update's fields against the page's properties (props) in name order, decoding each
// value by the property's type.
func planPageUpdate(in PageUpdateIn, props []Property, options optionsFunc) ([]propUpdate, error) {
	if err := checkFieldNames(in); err != nil {
		return nil, err
	}
	out := make([]propUpdate, 0, len(in.Fields))
	seen := map[string]bool{}
	for key, raw := range in.Fields {
		i := slices.IndexFunc(props, func(p Property) bool { return p.Name == key })
		if i < 0 {
			i = slices.IndexFunc(props, func(p Property) bool { return p.ID != "" && p.ID == key })
		}
		if i < 0 {
			// The name is input data that names nothing of the page's, and isn't echoed.
			return nil, invalid("input.fields: a member names no property of the page (by name or id; notion.page.get lists them)")
		}
		if seen[props[i].Name] {
			return nil, kit.FieldError(key, "names a property another member names too")
		}
		seen[props[i].Name] = true
		u, err := planProperty(key, props[i], raw, options)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].cur.Name < out[b].cur.Name })
	return out, nil
}

// checkFieldNames refuses an update without fields, or with a member name that can't be a property's name or id,
// before any read.
func checkFieldNames(in PageUpdateIn) error {
	if len(in.Fields) == 0 {
		return kit.NoFields()
	}
	for key := range in.Fields {
		if !textOK(key) {
			// The name is input data and isn't echoed.
			return invalid("input.fields: a member name must be a property's name or id (printable text)")
		}
	}
	return nil
}

// planProperty decodes one property's new value by the property's type.
func planProperty(key string, cur Property, raw json.RawMessage, options optionsFunc) (propUpdate, error) {
	null := kit.IsNull(raw)
	u := propUpdate{key: key, cur: cur, known: true}
	switch cur.Type {
	case "title", "rich_text":
		var s string
		if !null {
			if err := kit.DecodeField(key, raw, &s, "text, or null to clear"); err != nil {
				return u, err
			}
		}
		if cur.Type == "title" && s == "" {
			// Notion takes an empty title, but a page keeps one (09 Field updates: a title refuses null).
			return u, kit.FieldError(key, "text: a title can't be cleared")
		}
		if s != "" && !bodyOK(s) {
			return u, kit.FieldError(key, "text without control characters other than newline and tab")
		}
		rt := richText(s)
		if len(rt) > maxRichText {
			return u, kit.FieldError(key, "too long for one property value ("+strconv.Itoa(maxRichText*chunkRunes)+" characters at most)")
		}
		if rt == nil {
			rt = []map[string]any{}
		}
		u.send = map[string]any{cur.Type: rt}
		_, cut := cur.Truncated["text"]
		u.known = !cut
		u.before, u.after = textValue(cur.Text), textValue(s)
		u.same = cur.Text == s
	case "number":
		var n *float64
		if err := kit.DecodeField(key, raw, &n, "a number, or null to clear"); err != nil {
			return u, err
		}
		u.send = map[string]any{"number": n}
		u.before, u.after = numberValue(cur.Number), numberValue(n)
		u.same = (n == nil) == (cur.Number == nil) && (n == nil || *n == *cur.Number)
	case "checkbox":
		var b bool
		if null {
			return u, kit.FieldError(key, "true or false: a checkbox can't be cleared")
		}
		if err := kit.DecodeField(key, raw, &b, "true or false"); err != nil {
			return u, err
		}
		u.send = map[string]any{"checkbox": b}
		u.before, u.after = strconv.FormatBool(cur.Checkbox != nil && *cur.Checkbox), strconv.FormatBool(b)
		u.same = cur.Checkbox != nil && *cur.Checkbox == b
	case "select", "status":
		var name string
		if !null {
			if err := kit.DecodeField(key, raw, &name, "an option's name, or null to clear"); err != nil {
				return u, err
			}
		}
		have := ""
		if len(cur.Options) > 0 {
			have = cur.Options[0]
		}
		u.before, u.after = optionValue(have), optionValue(name)
		u.same = have == name
		if null {
			u.send = map[string]any{cur.Type: nil}
			break
		}
		o, err := findOptions(key, cur, []string{name}, options)
		if err != nil {
			return u, err
		}
		u.send = map[string]any{cur.Type: o[0]}
	case "multi_select":
		var names []string
		if !null {
			if err := kit.DecodeField(key, raw, &names, "option names, or null to clear"); err != nil {
				return u, err
			}
		}
		names = uniqueSorted(names)
		u.before, u.after = listValue(cur.Options), listValue(names)
		u.same = slices.Equal(uniqueSorted(cur.Options), names)
		os, err := findOptions(key, cur, names, options)
		if err != nil {
			return u, err
		}
		u.send = map[string]any{"multi_select": os}
	case "date":
		d, err := decodeDate(key, raw)
		if err != nil {
			return u, err
		}
		u.before, u.after = dateValue(cur.Date), dateValue(d)
		u.same = sameDate(cur.Date, d)
		if d == nil {
			u.send = map[string]any{"date": nil}
		} else {
			v := map[string]any{"start": d.Start}
			if d.End != "" {
				v["end"] = d.End
			}
			u.send = map[string]any{"date": v}
		}
	case "people", "relation":
		var ids []string
		if !null {
			if err := kit.DecodeField(key, raw, &ids, "ids, or null to clear"); err != nil {
				return u, err
			}
		}
		for _, id := range ids {
			if !isID(id) {
				return u, kit.FieldError(key, "ids in Notion's spelling (a UUID, lower case with hyphens)")
			}
		}
		ids = uniqueSorted(ids)
		have := cur.Relations
		field := "relations"
		if cur.Type == "people" {
			field, have = "people", nil
			for _, p := range cur.People {
				have = append(have, p.ID)
			}
		}
		_, cut := cur.Truncated[field]
		u.known = !cut
		u.before, u.after = listValue(have), listValue(ids)
		u.ids, u.have = ids, have
		u.same = slices.Equal(uniqueSorted(have), ids)
		refs := make([]map[string]string, len(ids))
		for i, id := range ids {
			refs[i] = map[string]string{"id": id}
		}
		u.send = map[string]any{cur.Type: refs}
	case "url", "email", "phone_number":
		var s *string
		if err := kit.DecodeField(key, raw, &s, "text, or null to clear"); err != nil {
			return u, err
		}
		if s != nil && (*s == "" || !textOK(*s)) {
			// Notion checks the length itself (2000 characters for a URL, 200 for an email or phone number).
			return u, kit.FieldError(key, "printable text, or null to clear")
		}
		have := map[string]string{"url": cur.URL, "email": cur.Email, "phone_number": cur.Phone}[cur.Type]
		u.send = map[string]any{cur.Type: s}
		u.before, u.after = textValue(have), textValue(deref(s))
		u.same = have == deref(s)
	default:
		return u, kit.FieldError(key, "a "+cur.Type+" property can't be set by this op (Notion computes it, or it holds files)")
	}
	return u, nil
}

// findOptions resolves option names to the database's options, by exact name: an unknown name is refused, so no
// option is created. A select, status or multi-select property exists only on a page in a database.
func findOptions(key string, cur Property, names []string, options optionsFunc) ([]map[string]string, error) {
	if len(names) == 0 {
		return []map[string]string{}, nil
	}
	os, err := options(cur.ID)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]string, 0, len(names))
	for _, n := range names {
		i := slices.IndexFunc(os, func(o nOption) bool { return o.Name == n })
		if i < 0 {
			return nil, kit.FieldError(key, "not an option of that property (notion.database.get lists them); no option is created")
		}
		if os[i].ID != "" {
			out = append(out, map[string]string{"id": os[i].ID})
		} else {
			out = append(out, map[string]string{"name": n}) // a preview's read, which has names only; never sent
		}
	}
	return out, nil
}

// decodeDate decodes a date value: a date or date-time, {"start", "end"}, or null (nil).
func decodeDate(key string, raw json.RawMessage) (*Date, error) {
	const want = `a date or date-time ("2026-12-31", RFC 3339), {"start": …, "end": …}, or null to clear`
	if kit.IsNull(raw) {
		return nil, nil
	}
	var d Date
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		d.Start = s
	} else if err := kit.DecodeField(key, raw, &d, want); err != nil {
		return nil, err
	}
	if !dateOK(d.Start) || d.End != "" && !dateOK(d.End) {
		return nil, kit.FieldError(key, want)
	}
	return &d, nil
}

// dateOK reports whether s is a date (2026-12-31) or an RFC 3339 date-time.
func dateOK(s string) bool {
	if _, err := time.Parse(time.DateOnly, s); err == nil {
		return true
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}

// sameDate compares two date values: dates as text, date-times as instants (Notion answers a date-time in its own
// spelling).
func sameDate(a, b *Date) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return kit.SameTime(a.Start, b.Start) && kit.SameTime(a.End, b.End)
}

func uniqueSorted(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return slices.Compact(out)
}

// Preview renderings of property values: text quoted whole (Go escapes keep it on one line), none for an empty value.

func textValue(s string) string {
	if s == "" {
		return "none"
	}
	return quoteText(s)
}

func quoteText(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return strconv.Quote(s)
}

func numberValue(n *float64) string {
	if n == nil {
		return "none"
	}
	return strconv.FormatFloat(*n, 'f', -1, 64)
}

func optionValue(s string) string { return textValue(s) }

func listValue(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	parts := make([]string, len(s))
	for i, x := range s {
		parts[i] = quoteText(x)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func dateValue(d *Date) string {
	if d == nil || d.Start == "" {
		return "none"
	}
	if d.End == "" {
		return quoteText(d.Start)
	}
	return quoteText(d.Start) + " to " + quoteText(d.End)
}

// pageUpdateChanges are an update's preview lines, the PATCH body's properties (by property id) and the names of
// the properties sent: those whose value differs, or can't be compared.
func pageUpdateChanges(us []propUpdate) ([]kit.FieldChange, map[string]any, []string) {
	lines := make([]kit.FieldChange, 0, len(us))
	props := map[string]any{}
	changed := []string{}
	for _, u := range us {
		lines = append(lines, kit.FieldChange{Name: quoteText(u.cur.Name), Before: u.before, After: u.after, Known: u.known})
		if !u.known || !u.same {
			props[u.cur.ID] = u.send
			changed = append(changed, u.key)
		}
	}
	slices.Sort(changed)
	return lines, props, changed
}

// PageUpdate sets property values of a page by property name or id (PATCH /pages/{page} with properties, by
// property id), after reading the page (notion.page.get) and, for options, its database (notion.database.get):
// options are sent by id, so none is created. Properties that already have the value are not sent; when none
// differs nothing is, and the update succeeds (natural idempotency: a retry of one that went through). Notion has no
// conditional update: if_updated_at, which the input requires and the approval statement carries, is checked against
// the page's last_edited_time as read just before the write. A property whose value the read cuts (a long text, a
// long relation) can't be compared and is always sent, so a retry of such an update meets that check. The statement
// names people and related pages (notion.user.get, notion.page.get) while the preview's declared reads last. Notion has no
// property that changes who can read a page or whom it is attributed to that an update could set (created_by and the
// like are computed and refused).
var PageUpdate = kit.Op[PageUpdateIn, PageUpdateResult]{
	ID: "notion.page.update", Version: 1, Title: "Update a page's properties",
	Summary: "Update properties of Notion page {page} (if unchanged since {if_updated_at})",
	Targets: pageTargets,
	Preview: func(ctx kit.Ctx, in PageUpdateIn) (kit.Preview, error) {
		if err := checkFieldNames(in); err != nil {
			return kit.Preview{}, err
		}
		var p Page
		if err := kit.ReadOp(ctx, PageGet.ID, PageGetIn{PageRef: in.PageRef, View: kit.View{Fields: kit.FieldsStandard}}, &p); err != nil {
			return kit.Preview{}, err
		}
		if p.ID != in.Page || in.Database != "" && p.Database != in.Database {
			return kit.Preview{}, errNotPage
		}
		var db *Database
		schema := func() (*Database, error) {
			if db == nil {
				var d Database
				if err := kit.ReadOp(ctx, DatabaseGet.ID, DatabaseGetIn{DatabaseRef: DatabaseRef{Database: p.Database},
					View: kit.View{Fields: kit.FieldsStandard}}, &d); err != nil {
					return nil, err
				}
				db = &d
			}
			return db, nil
		}
		options := func(propID string) ([]nOption, error) {
			if p.Database == "" {
				return nil, nil
			}
			db, err := schema()
			if err != nil {
				return nil, err
			}
			for _, sp := range db.Properties {
				if sp.ID == propID {
					os := make([]nOption, len(sp.Options))
					for i, n := range sp.Options {
						os[i] = nOption{Name: n}
					}
					return os, nil
				}
			}
			return nil, nil
		}
		us, err := planPageUpdate(in, p.Properties, options)
		if err != nil {
			return kit.Preview{}, err
		}
		// related is the database a relation property links to, "" when the read budget leaves no read for it.
		related := func(propID string) (string, error) {
			if p.Database == "" || db == nil && !kit.CanRead(ctx, 1) {
				return "", nil
			}
			db, err := schema()
			if err != nil {
				return "", err
			}
			for _, sp := range db.Properties {
				if sp.ID == propID {
					return sp.Database, nil
				}
			}
			return "", nil
		}
		unnamed, err := nameRefs(ctx, p, us, related)
		if err != nil {
			return kit.Preview{}, err
		}
		lines, _, _ := pageUpdateChanges(us)
		head := "Update " + target(in.PageRef) + " " + quoteText(p.Title) + ", as read at its last edit " + editedText(p.LastEditedTime)
		if !kit.SameTime(in.IfUpdatedAt, p.LastEditedTime) {
			head += "; it changed since the caller read it (if_updated_at " + editedText(in.IfUpdatedAt) +
				"), so the update will be refused unless every property already has its value"
		}
		pv := kit.FieldsPreview(head, lines)
		if unnamed {
			pv.RiskNotes = append(pv.RiskNotes, "Some people and related pages the page doesn't name weren't read for their names (the preview's read limit): they show by id, marked (name not read).")
		}
		pv.RiskNotes = append(pv.RiskNotes,
			"Visible to everyone who can see the page, on the web too if the page is published; automations on the database may run.",
			"Text properties are replaced with plain text (their formatting, links and mentions are dropped); multi-select, people and relation properties are replaced as a whole.",
		)
		return pv, nil
	},
	Run: func(ctx kit.Ctx, in PageUpdateIn) (PageUpdateResult, error) {
		if err := checkFieldNames(in); err != nil {
			return PageUpdateResult{}, err
		}
		raw, err := checkPageVia(ctx, PageGet.ID, in.PageRef)
		if err != nil {
			return PageUpdateResult{}, err
		}
		page := projectPage(raw)
		var db *nDatabase
		options := func(propID string) ([]nOption, error) {
			if page.Database == "" {
				return nil, nil
			}
			if db == nil {
				d, err := getDatabaseVia(ctx, DatabaseGet.ID, page.Database)
				if err != nil {
					return nil, err
				}
				db = &d
			}
			for _, sp := range db.Properties {
				if sp.ID == propID {
					return slices.DeleteFunc(slices.Clone(sp.options()), func(o nOption) bool { return o.ID == "" }), nil
				}
			}
			return nil, nil
		}
		us, err := planPageUpdate(in, page.Properties, options)
		if err != nil {
			return PageUpdateResult{}, err
		}
		_, props, changed := pageUpdateChanges(us)
		if len(changed) == 0 {
			return PageUpdateResult{Page: page, Changed: changed}, nil
		}
		if err := kit.CheckUnchanged(in.IfUpdatedAt, page.LastEditedTime); err != nil {
			return PageUpdateResult{}, err
		}
		// The approved write is the one its preview showed: a person or related page the preview refused refuses
		// it here too, nothing sent (Notion drops a page of another database from a relation without an error).
		related := func(propID string) (string, error) {
			if page.Database == "" || db == nil && !kit.CanRead(ctx, 1) {
				return "", nil
			}
			if db == nil {
				d, err := getDatabaseVia(ctx, DatabaseGet.ID, page.Database)
				if err != nil {
					return "", err
				}
				db = &d
			}
			for _, sp := range db.Properties {
				if sp.ID == propID && sp.Relation != nil {
					return idOnly(sp.Relation.DatabaseID), nil
				}
			}
			return "", nil
		}
		if _, err := nameRefs(ctx, page, us, related); err != nil {
			return PageUpdateResult{}, err
		}
		var p nPage
		if err := do(ctx, request(ctx, "PATCH", "/pages/{page}", kit.Path(in.Page), kit.JSON(map[string]any{"properties": props})), &p); err != nil {
			return PageUpdateResult{}, err
		}
		if p.ID != in.Page {
			return PageUpdateResult{}, kit.ErrUpstreamBody
		}
		after := projectPage(p)
		out := PageUpdateResult{Page: after, Changed: []string{}}
		// The properties sent are compared again with the answer: one that still differs (and isn't cut in the
		// answer) was left as it was, and is reported apart, not as changed.
		var still []string
		if again, err := planPageUpdate(in, after.Properties, options); err == nil {
			for _, u := range again {
				if u.known && !u.same {
					still = append(still, u.key)
				}
			}
		}
		for _, name := range changed {
			if slices.Contains(still, name) {
				out.NotApplied = append(out.NotApplied, name)
			} else {
				out.Changed = append(out.Changed, name)
			}
		}
		return out, nil
	},
}

// editedText renders a page's last edit time: a timestamp as it is, anything else quoted.
func editedText(s string) string {
	if _, ok := kit.ParseTime(s); ok {
		return s
	}
	return quoteText(s)
}

// nameRefs renders the people and relation properties of an update with names: people the page names already, and
// the other ids (new ones first) read one by one while the run's declared reads last (kit.ReadsLeft), a person with
// notion.user.get and a related page with notion.page.get. A read that fails fails the preview (Notion refuses an id
// the integration can't see too), and so does an answer for another id. It reports whether some ids were left
// without a name.
func nameRefs(ctx kit.Ctx, p Page, us []propUpdate, related func(propID string) (string, error)) (bool, error) {
	names := map[string]string{}
	for _, pr := range p.Properties {
		for _, pe := range pr.People {
			if pe.Name != "" {
				names[pe.ID] = pe.Name
			}
		}
	}
	unnamed := false
	for pass := 0; pass < 2; pass++ { // the new ids first, then those the page holds
		for _, u := range us {
			if u.cur.Type != "people" && u.cur.Type != "relation" {
				continue
			}
			ids := u.ids
			if pass == 1 {
				ids = u.have
			}
			for _, id := range ids {
				if _, ok := names[id]; ok {
					continue
				}
				if !kit.CanRead(ctx, 1) {
					unnamed = true
					continue
				}
				if u.cur.Type == "people" {
					var nu NotionUser
					if err := kit.ReadOp(ctx, UserGet.ID, UserGetIn{User: id}, &nu); err != nil {
						return false, kit.UnknownRef(err, u.key, "no user "+id+" the integration can see (notion.user.get)")
					}
					if nu.ID != id {
						return false, kit.ErrUpstreamBody
					}
					names[id] = nu.Name
				} else {
					var rp Page
					if err := kit.ReadOp(ctx, PageGet.ID, PageGetIn{PageRef: PageRef{Page: id}, View: kit.View{Fields: kit.FieldsMinimal}}, &rp); err != nil {
						return false, kit.UnknownRef(err, u.key, "no page "+id+" the integration can see (notion.page.get)")
					}
					if rp.ID != id {
						return false, errNotPage
					}
					if pass == 0 {
						want, err := related(u.cur.ID)
						if err != nil {
							return false, err
						}
						if want != "" && rp.Database != want {
							// Notion drops a page of another database from a relation without an error.
							return false, kit.FieldError(u.key, "page "+id+" isn't in the database the relation links to ("+want+")")
						}
					}
					names[id] = rp.Title
				}
			}
		}
	}
	for i := range us {
		if us[i].cur.Type == "people" || us[i].cur.Type == "relation" {
			us[i].before, us[i].after = namedList(us[i].have, names), namedList(us[i].ids, names)
		}
	}
	return unnamed, nil
}

// namedList renders ids with their names where read: [id "name", id (name not read)].
func namedList(ids []string, names map[string]string) string {
	if len(ids) == 0 {
		return "none"
	}
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = id
		if n, ok := names[id]; ok {
			parts[i] += " " + quoteText(n)
		} else {
			parts[i] += " (name not read)"
		}
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// --- notion.user.get ---

// UserGetIn names a user of the workspace.
type UserGetIn struct {
	User string `json:"user" kelso:"summary" doc:"User id (a UUID, lower case with hyphens), as a people property or a comment names it." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

// NotionUser is a user of the workspace: a person or a bot (an integration), by name. Its e-mail address is not
// read.
type NotionUser struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// UserGet reads one user of the workspace (GET /users/{user}): notion.page.update's preview names the people it
// sets.
var UserGet = kit.Op[UserGetIn, NotionUser]{
	ID: "notion.user.get", Version: 1, Title: "Get a user", Summary: "Read Notion user {user}",
	Run: func(ctx kit.Ctx, in UserGetIn) (NotionUser, error) {
		var u nUser
		if err := do(ctx, request(ctx, "GET", "/users/{user}", kit.Path(in.User)), &u); err != nil {
			return NotionUser{}, err
		}
		if u.ID != in.User {
			return NotionUser{}, kit.ErrUpstreamBody
		}
		return NotionUser{ID: u.ID, Name: u.Name, Type: u.Type}, nil
	},
}
