package jira

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Field updates (09 Field updates). atlassian.jira.issue.field.list reads an issue with its edit screen (editmeta:
// the fields this issue lets the account edit, their types, operations and allowed values) and each of those
// fields' current value; atlassian.jira.issue.update sets fields by Jira field id with Jira's own field values (the
// "fields" object of PUT /issue/{issue}), refusing before anything is sent a field the edit screen doesn't offer, a
// field it can't set (operations without "set") and the clearing of a required one. The field list is the update's
// declared read, in the preview (each field's value now -> the new value) and in Run (the precondition, and the
// fields that already hold the value are left out).
//
// The approval statement shows what is sent: a value that names a user, an option, a priority or a version names it
// by exactly one identifier (id, accountId, key, name or value), shown as sent with the name it resolves to (the
// field's allowed values, the value the issue holds, or atlassian.jira.user.lookup for a user); an object with two
// identifiers, or with an identifier and other members, is refused, since the preview could show one while Jira acts
// on the other. A user is named by the identifier the deployment takes (accountId on Cloud, name or key on Data
// Center) and looked up by that same identifier. Fields that change who can read the issue or whom it is attributed
// to (the security level, the reporter, the creator, an issue restriction, a service desk request's participants and
// organizations, which open it in the customer portal) are refused: a field update's approval doesn't weigh that.

// --- atlassian.jira.issue.field.list ---

// IssueFieldListIn names the issue whose editable fields to list.
type IssueFieldListIn struct {
	IssueRef
}

// EditField is one field the issue's edit screen offers.
type EditField struct {
	// ID is the field id atlassian.jira.issue.update takes (summary, duedate, customfield_10010, …); Name its
	// display name.
	ID   string `json:"id"`
	Name string `json:"name"`
	// Type is Jira's schema type (string, date, datetime, number, array, user, priority, option, version, …); Items
	// an array's element type; Custom a custom field's type key.
	Type   string `json:"type"`
	Items  string `json:"items,omitempty"`
	Custom string `json:"custom,omitempty"`
	// Required fields can't be cleared. Operations are what an edit may do (set, add, remove, edit);
	// atlassian.jira.issue.update needs set.
	Required   bool     `json:"required"`
	Operations []string `json:"operations"`
	// Allowed are the values Jira lists for a field with a fixed set (priorities, options, versions, components),
	// all of them as Jira answers them; none for a free field or a user picker.
	Allowed []AllowedValue `json:"allowed,omitempty"`
	// Value is the field's value now, as Jira answers it, without its REST links, avatars, icons and e-mail
	// addresses; null when empty.
	Value any `json:"value"`
	// Truncated names allowed values left out ({"allowed": n}): those Jira answers without an id.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// AllowedValue is one value of a field with a fixed set: its id and its name (or option value).
type AllowedValue struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// EditFields is an issue's editable fields and their values.
type EditFields struct {
	ProjectID string `json:"project_id"`
	IssueID   string `json:"issue_id"`
	Key       string `json:"key"`
	Summary   string `json:"summary"`
	// Updated is the issue's last-update time: atlassian.jira.issue.update's if_updated_at.
	Updated string      `json:"updated"`
	Fields  []EditField `json:"fields"`
}

// jIssueEdit is an issue answer with its edit screen (expand=editmeta) and each field kept as Jira sent it.
type jIssueEdit struct {
	ID       string                     `json:"id"`
	Key      string                     `json:"key"`
	Fields   map[string]json.RawMessage `json:"fields"`
	EditMeta struct {
		Fields map[string]jEditMetaField `json:"fields"`
	} `json:"editmeta"`
}

type jEditMetaField struct {
	Required bool   `json:"required"`
	Name     string `json:"name"`
	Schema   struct {
		Type   string `json:"type"`
		Items  string `json:"items"`
		Custom string `json:"custom"`
	} `json:"schema"`
	Operations    []string          `json:"operations"`
	AllowedValues []json.RawMessage `json:"allowedValues"`
}

// editFieldsQuery asks for every field but the lists that are never set by an edit and can be long (comments,
// attachments, work log entries, links), and for the edit screen.
var editFieldsQuery = []kit.RequestOption{kit.Query("fields", "*all,-comment,-attachment,-worklog,-issuelinks"),
	kit.Query("expand", "editmeta")}

// IssueFieldList lists the fields an issue's edit screen offers with their current values: one read of the issue
// with its edit screen (GET /issue/{issue}?expand=editmeta), after which the project check runs on the answer, so an
// issue of another project is not_found and none of it is returned.
var IssueFieldList = kit.Op[IssueFieldListIn, EditFields]{
	ID: "atlassian.jira.issue.field.list", Version: 1, Title: "List an issue's editable fields",
	Summary: "List editable fields of Jira issue {issue} in project {project}",
	Targets: issueTargets,
	Run: func(ctx kit.Ctx, in IssueFieldListIn) (EditFields, error) {
		var raw jIssueEdit
		if err := do(ctx, request(ctx, "GET", "/issue/{issue}", append([]kit.RequestOption{kit.Path(in.Issue)}, editFieldsQuery...)...), &raw); err != nil {
			return EditFields{}, err
		}
		var project struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw.Fields["project"], &project)
		if raw.ID != in.Issue || project.ID != in.Project {
			return EditFields{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: msgOtherProject}
		}
		meta := raw.EditMeta.Fields
		ids := make([]string, 0, len(meta))
		for id := range meta {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		out := EditFields{ProjectID: in.Project, IssueID: in.Issue, Key: raw.Key, Fields: make([]EditField, 0, len(ids))}
		_ = json.Unmarshal(raw.Fields["summary"], &out.Summary)
		_ = json.Unmarshal(raw.Fields["updated"], &out.Updated)
		for _, id := range ids {
			m := meta[id]
			f := EditField{ID: id, Name: m.Name, Type: m.Schema.Type, Items: m.Schema.Items, Custom: m.Schema.Custom,
				Required: m.Required, Operations: m.Operations, Value: fieldValue(raw.Fields[id])}
			if f.Operations == nil {
				f.Operations = []string{}
			}
			for _, a := range m.AllowedValues {
				if v, ok := allowedValue(a); ok {
					f.Allowed = append(f.Allowed, v)
				}
			}
			if len(f.Allowed) < len(m.AllowedValues) {
				f.Truncated.Cut("allowed", len(m.AllowedValues)) // a value without an id, which no edit could name
			}
			out.Fields = append(out.Fields, f)
		}
		return out, nil
	},
}

// noise are the members of Jira's field values that say nothing about the value: REST links, images, and a user's
// e-mail address, time zone and account details.
var noise = []string{"self", "avatarUrls", "iconUrl", "emailAddress", "timeZone", "active", "accountType", "locale", "expand"}

// fieldValue decodes a field's value without noise, its numbers as Jira wrote them; empty values (null, "", [], {})
// are nil.
func fieldValue(raw json.RawMessage) any {
	var v any
	if len(raw) == 0 || decodeNumbers(raw, &v) != nil {
		return nil
	}
	v = denoise(v)
	if empty(v) {
		return nil
	}
	return v
}

func denoise(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range noise {
			delete(x, k)
		}
		for k, e := range x {
			x[k] = denoise(e)
		}
	case []any:
		for i, e := range x {
			x[i] = denoise(e)
		}
	}
	return v
}

// allowedValue is an allowed value's id and name (an option's value); a value without an id is skipped.
func allowedValue(raw json.RawMessage) (AllowedValue, bool) {
	var a struct {
		ID    any    `json:"id"`
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	if decodeNumbers(raw, &a) != nil || a.ID == nil {
		return AllowedValue{}, false
	}
	id := ""
	switch x := a.ID.(type) {
	case string:
		id = x
	case json.Number:
		id = x.String()
	default:
		return AllowedValue{}, false
	}
	name := a.Name
	if name == "" {
		name = a.Value
	}
	return AllowedValue{ID: id, Name: name}, true
}

// --- atlassian.jira.issue.update ---

// fieldIDRE is a Jira field id: a system field's (summary, duedate, timetracking) or customfield_<n>.
var fieldIDRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)

// IssueUpdateIn sets fields of an issue.
type IssueUpdateIn struct {
	IssueRef
	Fields      map[string]json.RawMessage `json:"fields" kelso:"free_text" doc:"The fields to set, by Jira field id (summary, description, duedate, labels, priority, assignee, customfield_10010, …: atlassian.jira.issue.field.list names the issue's editable fields, their types and allowed values), each with its value as Jira's edit API takes it: summary and description text (description in wiki markup), duedate \"2026-12-31\", labels [\"a\",\"b\"] (the whole set), priority {\"id\":\"3\"} or {\"name\":\"High\"}, assignee {\"accountId\":\"…\"} on Cloud or {\"name\":\"…\"} (or {\"key\":\"…\"}) on Data Center, an option {\"value\":\"…\"}: an object names its value by exactly one of id, accountId, key, name or value, and nothing else. null clears a field that isn't required. A field the issue's edit screen doesn't offer, or can't set, is refused, and so are the security level, reporter, creator, issue restriction and a service desk request's participants and organizations (they change who can read the issue or whom it is attributed to)."`
	IfUpdatedAt string                     `json:"if_updated_at" kelso:"summary" doc:"The item's last-update time as you read it (its updated), required: the approval statement carries it, and the update is refused with conflict, nothing sent, if the item changed since (unless every field already has its value: then nothing is sent and the update succeeds)." jsonschema:"minLength=1,maxLength=64"`
}

// IssueUpdateResult is what an update changed.
type IssueUpdateResult struct {
	ProjectID string `json:"project_id"`
	IssueID   string `json:"issue_id"`
	Key       string `json:"key"`
	// Changed are the field ids sent, in id order; empty when every field already had its value and nothing was
	// sent.
	Changed []string `json:"changed"`
}

// fieldUpdate is one field of an update, checked against the edit screen.
type fieldUpdate struct {
	meta  EditField
	value any // the new value, decoded with its numbers as sent; nil clears
	raw   json.RawMessage
}

// identKeys are the members by which Jira's edit API names a user, an option, a priority, a version or an issue.
var identKeys = []string{"id", "accountId", "key", "name", "value"}

// guarded are the system fields an update never sets: they change who can read the issue (security, an issue
// restriction) or whom it is attributed to (reporter, creator). guardedTypes are the schema types of such fields,
// custom ones included; guardedCustom the custom field types that do: Jira Service Management's request
// participants and organizations, which give their members the request in the customer portal.
var (
	guarded       = []string{"security", "reporter", "creator", "issuerestriction"}
	guardedTypes  = []string{"securitylevel", "issuerestriction"}
	guardedCustom = []string{"com.atlassian.servicedesk:sd-request-participants", "com.atlassian.servicedesk:sd-customer-organizations"}
)

const msgGuarded = "changes who can read the issue or whom it is attributed to; a field update doesn't set it (09 Field updates)"

// checkFieldIDs refuses an update without fields, with a member name that isn't a Jira field id, or naming a
// guarded field, before any read; it returns the ids in order.
func checkFieldIDs(in IssueUpdateIn) ([]string, error) {
	if len(in.Fields) == 0 {
		return nil, kit.NoFields()
	}
	ids := make([]string, 0, len(in.Fields))
	for id := range in.Fields {
		if !fieldIDRE.MatchString(id) {
			// The name is input data and isn't echoed.
			return nil, &kit.CallError{Code: problem.InvalidInput, Reason: "input.fields: a member name isn't a Jira field id"}
		}
		if slices.Contains(guarded, id) {
			return nil, kit.FieldError(id, msgGuarded)
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

// decodeNumbers decodes JSON keeping numbers as written (json.Number), so a large or precise number is compared and
// shown as sent, not as a float64.
func decodeNumbers(raw []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// checkIdents refuses a value whose objects don't name their value by exactly one identifier: an object with an
// identifier member (id, accountId, key, name, value) must have no other member, and its identifier is text (an id
// may be a number). Objects without one (timetracking) and arrays are checked member by member.
func checkIdents(id string, v any) error {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if err := checkIdents(id, e); err != nil {
				return err
			}
		}
	case map[string]any:
		n := 0
		for _, k := range identKeys {
			if _, ok := x[k]; ok {
				n++
			}
		}
		if n == 0 {
			for _, e := range x {
				if err := checkIdents(id, e); err != nil {
					return err
				}
			}
			return nil
		}
		if n > 1 || len(x) > 1 {
			return kit.FieldError(id, "an object names its value by exactly one of id, accountId, key, name or value, and nothing else")
		}
		for _, k := range identKeys {
			switch y := x[k].(type) {
			case nil:
			case string:
				if y == "" {
					return kit.FieldError(id, "an object's "+k+" is empty")
				}
			case json.Number:
				if k != "id" {
					return kit.FieldError(id, "an object's "+k+" is text")
				}
			default:
				return kit.FieldError(id, "an object's "+k+" is text")
			}
		}
	}
	return nil
}

// objectTypes are the schema types whose values Jira's edit API takes as an object naming the value (checkIdents).
var objectTypes = []string{"user", "option", "priority", "version", "component", "issuetype", "resolution", "group"}

// checkType refuses a value that isn't of the field's schema type as the edit screen gives it, before anything is
// sent (Jira would refuse it only with the write): text for a string, a date as YYYY-MM-DD, a date-time as RFC 3339
// or Jira's spelling of it, a number, an object for a user, option, priority, version, …, and an array of those
// for an array. Other types (Jira's own and apps') are left to Jira.
func checkType(m EditField, v any) error {
	if m.Type == "array" {
		l, ok := v.([]any)
		if !ok {
			return kit.FieldError(m.ID, "the value must be an array (the whole set)")
		}
		for _, e := range l {
			if err := checkScalar(m.ID, m.Items, e, "each element of the array"); err != nil {
				return err
			}
		}
		return nil
	}
	return checkScalar(m.ID, m.Type, v, "the value")
}

// checkScalar checks one value (what: the value, or an array's element) against a schema type; see checkType.
func checkScalar(id, typ string, v any, what string) error {
	ok := true
	want := ""
	switch {
	case typ == "string":
		_, ok = v.(string)
		want = "text"
	case typ == "date":
		s, _ := v.(string)
		_, err := time.Parse(time.DateOnly, s)
		ok, want = err == nil, "a date as YYYY-MM-DD"
	case typ == "datetime":
		s, _ := v.(string)
		_, ok = kit.ParseTime(s)
		want = "a date and time as 2026-12-31T10:00:00.000+0000"
	case typ == "number":
		_, ok = v.(json.Number)
		want = "a number"
	case slices.Contains(objectTypes, typ):
		_, ok = v.(map[string]any)
		want = "an object naming the " + typ + ` ({"id": …}, {"name": …}, …)`
	}
	if !ok {
		return kit.FieldError(id, what+" must be "+want)
	}
	return nil
}

// planIssueUpdate checks an update's fields against the issue's edit screen, in id order.
func planIssueUpdate(in IssueUpdateIn, ef EditFields) ([]fieldUpdate, error) {
	ids, err := checkFieldIDs(in)
	if err != nil {
		return nil, err
	}
	out := make([]fieldUpdate, 0, len(ids))
	for _, id := range ids {
		i := slices.IndexFunc(ef.Fields, func(f EditField) bool { return f.ID == id })
		if i < 0 {
			return nil, kit.FieldError(id, "the issue's edit screen doesn't offer this field (atlassian.jira.issue.field.list lists those it does)")
		}
		m := ef.Fields[i]
		if slices.Contains(guardedTypes, m.Type) || slices.Contains(guardedTypes, m.Items) || slices.Contains(guardedCustom, m.Custom) {
			return nil, kit.FieldError(id, msgGuarded)
		}
		if !slices.Contains(m.Operations, "set") {
			return nil, kit.FieldError(id, "Jira doesn't let this field be set on this issue (operations: "+strings.Join(m.Operations, ", ")+")")
		}
		var v any
		if err := decodeNumbers(in.Fields[id], &v); err != nil {
			return nil, kit.FieldError(id, "must be a JSON value")
		}
		if err := checkIdents(id, v); err != nil {
			return nil, err
		}
		if empty(v) {
			if m.Required {
				return nil, kit.FieldError(id, "required on this issue; it can't be cleared")
			}
			v = nil
		} else if err := checkType(m, v); err != nil {
			return nil, err
		}
		out = append(out, fieldUpdate{meta: m, value: v, raw: in.Fields[id]})
	}
	return out, nil
}

// clearValue is what clears a field: [] for an array field (Jira's edit replaces an array's elements with those
// sent), null for any other.
func clearValue(m EditField) json.RawMessage {
	if m.Type == "array" {
		return json.RawMessage("[]")
	}
	return json.RawMessage("null")
}

// issueUpdateChanges are an update's preview lines, the PUT body's fields and the ids sent: the fields whose value
// differs from the one read. users are the names of the users the preview looked up, by the identifier sent; Run
// passes none.
func issueUpdateChanges(us []fieldUpdate, users map[userRef]string) ([]kit.FieldChange, map[string]json.RawMessage, []string, error) {
	lines := make([]kit.FieldChange, 0, len(us))
	body := map[string]json.RawMessage{}
	changed := []string{}
	for _, u := range us {
		// A field is named by its id, with its display name when that says more (a custom field's).
		name := u.meta.ID
		if u.meta.Name != "" && !strings.EqualFold(strings.ReplaceAll(u.meta.Name, " ", ""), u.meta.ID) {
			name += " (" + quoteValue(u.meta.Name) + ")"
		}
		after, err := renderNew(u.meta, u.value, users)
		if err != nil {
			return nil, nil, nil, err
		}
		lines = append(lines, kit.FieldChange{Name: name, Before: renderValue(u.meta.Value), After: after, Known: true})
		if !matches(u.value, u.meta.Value) {
			raw := u.raw
			if u.value == nil {
				raw = clearValue(u.meta)
			}
			body[u.meta.ID] = raw
			changed = append(changed, u.meta.ID)
		}
	}
	return lines, body, changed, nil
}

// readFieldsForUpdate reads the issue's edit screen and values with a declared read of atlassian.jira.issue.field.list,
// whose project check refuses an issue outside ref's project; the answer is checked again here. Values are decoded
// with their numbers as Jira wrote them.
func readFieldsForUpdate(ctx kit.Ctx, ref IssueRef) (EditFields, error) {
	var raw json.RawMessage
	if err := kit.ReadOp(ctx, IssueFieldList.ID, IssueFieldListIn{IssueRef: ref}, &raw); err != nil {
		return EditFields{}, err
	}
	var ef EditFields
	if err := decodeNumbers(raw, &ef); err != nil {
		return EditFields{}, kit.ErrUpstreamBody
	}
	if ef.IssueID != ref.Issue || ef.ProjectID != ref.Project {
		return EditFields{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: msgOtherProject}
	}
	return ef, nil
}

// isUserField reports whether a field holds users (a user picker, single or multiple).
func isUserField(m EditField) bool { return m.Type == "user" || m.Type == "array" && m.Items == "user" }

// userRef is a user as a value names it: by the identifier kind (accountId, name or key) and its value.
type userRef struct{ by, id string }

// userKinds are the identifiers by which an update names a user on Cloud and on Data Center.
func userKinds(cloud bool) []string {
	if cloud {
		return []string{"accountId"}
	}
	return []string{"name", "key"}
}

// checkUsers refuses a user field's value that names a user by an identifier the deployment doesn't take (only
// accountId on Cloud; name or key on Data Center), so the preview looks a user up by the identifier Jira acts on.
func checkUsers(cloud bool, us []fieldUpdate) error {
	kinds := userKinds(cloud)
	for _, u := range us {
		if !isUserField(u.meta) {
			continue
		}
		var bad bool
		walkObjects(u.value, func(x map[string]any) {
			if k, _, ok := ident(x); ok && !slices.Contains(kinds, k) {
				bad = true
			}
		})
		if bad {
			return kit.FieldError(u.meta.ID, "a user is named by "+strings.Join(kinds, " or ")+" on this Jira")
		}
	}
	return nil
}

// walkObjects calls f on each object of a value: the value itself or an array's elements.
func walkObjects(v any, f func(map[string]any)) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			walkObjects(e, f)
		}
	case map[string]any:
		f(x)
	}
}

// lookupUsers names the users an update sets that the issue's current values don't, reading
// atlassian.jira.user.lookup by the identifier each is sent with, while the run's declared reads last
// (kit.ReadsLeft). A user Jira doesn't know fails the read, and so the preview. It reports whether users were left
// unnamed.
func lookupUsers(ctx kit.Ctx, us []fieldUpdate) (map[userRef]string, bool, error) {
	users := map[userRef]string{}
	for _, u := range us {
		walkObjects(u.meta.Value, func(x map[string]any) {
			dn, _ := x["displayName"].(string)
			if dn == "" {
				return
			}
			for _, k := range []string{"accountId", "name", "key"} {
				if s, ok := x[k].(string); ok && s != "" {
					users[userRef{k, s}] = dn
				}
			}
		})
	}
	unnamed := false
	for _, u := range us {
		if !isUserField(u.meta) {
			continue
		}
		var refs []userRef
		walkObjects(u.value, func(x map[string]any) {
			if k, id, ok := ident(x); ok {
				refs = append(refs, userRef{k, id})
			}
		})
		for _, r := range refs {
			if _, ok := users[r]; ok {
				continue
			}
			if !kit.CanRead(ctx, 1) {
				unnamed = true
				continue
			}
			var who User
			if err := kit.ReadOp(ctx, UserLookup.ID, UserLookupIn{User: r.id, By: r.by}, &who); err != nil {
				return nil, false, kit.UnknownRef(err, u.meta.ID, "no user with "+r.by+" "+strconv.Quote(r.id)+" (atlassian.jira.user.lookup)")
			}
			users[r] = who.Name
		}
	}
	return users, unnamed, nil
}

// IssueUpdate sets fields of an issue by Jira field id (PUT /issue/{issue} with fields), after checking each against
// the issue's edit screen. Fields that already hold the value are not sent; when none differs nothing is, and the
// update succeeds (natural idempotency: a retry of one that went through). Jira has no conditional edit:
// if_updated_at, which the input requires and the approval statement carries, is checked against the issue's
// updated time as the field list reads it, just before the write.
var IssueUpdate = kit.Op[IssueUpdateIn, IssueUpdateResult]{
	ID: "atlassian.jira.issue.update", Version: 1, Title: "Update an issue's fields",
	Summary: "Update fields of Jira issue {issue} in project {project} (if unchanged since {if_updated_at})",
	Targets: issueTargets,
	Preview: func(ctx kit.Ctx, in IssueUpdateIn) (kit.Preview, error) {
		if _, err := checkFieldIDs(in); err != nil {
			return kit.Preview{}, err
		}
		ef, err := readFieldsForUpdate(ctx, in.IssueRef)
		if err != nil {
			return kit.Preview{}, err
		}
		us, err := planIssueUpdate(in, ef)
		if err != nil {
			return kit.Preview{}, err
		}
		if err := checkUsers(Cloud(ctx.Connection()), us); err != nil {
			return kit.Preview{}, err
		}
		users, unnamed, err := lookupUsers(ctx, us)
		if err != nil {
			return kit.Preview{}, err
		}
		lines, _, _, err := issueUpdateChanges(us, users)
		if err != nil {
			return kit.Preview{}, err
		}
		project, _, _ := strings.Cut(ef.Key, "-")
		head := "Update " + key(ef.Key) + " " + quoteValue(ef.Summary) + " (issue " + in.Issue + " in project " +
			key(project) + ", " + in.Project + "), as read at its update " + updatedText(ef.Updated)
		if !kit.SameTime(in.IfUpdatedAt, ef.Updated) {
			head += "; it changed since the caller read it (if_updated_at " + updatedText(in.IfUpdatedAt) +
				"), so the update will be refused unless every field already has its value"
		}
		pv := kit.FieldsPreview(head, lines)
		pv.RiskNotes = []string{
			"Visible to everyone who can browse the issue; Jira notifies its watchers and a new assignee, and automation rules may run.",
			"Text fields are wiki markup: [~…] mentions notify those users. Array fields (labels, components, versions) are replaced as a whole.",
		}
		if unnamed {
			pv.RiskNotes = append(pv.RiskNotes, "Some users the issue doesn't name weren't looked up (the preview's read limit): they show by the id sent, marked (name not read).")
		}
		return pv, nil
	},
	Run: func(ctx kit.Ctx, in IssueUpdateIn) (IssueUpdateResult, error) {
		if _, err := checkFieldIDs(in); err != nil {
			return IssueUpdateResult{}, err
		}
		ef, err := readFieldsForUpdate(ctx, in.IssueRef)
		if err != nil {
			return IssueUpdateResult{}, err
		}
		us, err := planIssueUpdate(in, ef)
		if err != nil {
			return IssueUpdateResult{}, err
		}
		if err := checkUsers(Cloud(ctx.Connection()), us); err != nil {
			return IssueUpdateResult{}, err
		}
		_, body, changed, err := issueUpdateChanges(us, nil)
		if err != nil {
			return IssueUpdateResult{}, err
		}
		out := IssueUpdateResult{ProjectID: in.Project, IssueID: in.Issue, Key: ef.Key, Changed: changed}
		if len(changed) == 0 {
			return out, nil
		}
		if err := kit.CheckUnchanged(in.IfUpdatedAt, ef.Updated); err != nil {
			return IssueUpdateResult{}, err
		}
		// The approved write is the one its preview showed: a user the preview refused refuses it here too,
		// nothing sent.
		if _, _, err := lookupUsers(ctx, us); err != nil {
			return IssueUpdateResult{}, err
		}
		if err := do(ctx, request(ctx, "PUT", "/issue/{issue}", kit.Path(in.Issue),
			kit.JSON(map[string]any{"fields": body})), nil); err != nil {
			return IssueUpdateResult{}, err
		}
		return out, nil
	},
}

// --- atlassian.jira.user.lookup ---

// UserLookupIn names a user.
type UserLookupIn struct {
	User string `json:"user" kelso:"summary" doc:"The user: an accountId on Jira Cloud, a user name or user key on Data Center (User.id in outputs is the accountId or the user name)." jsonschema:"minLength=1,maxLength=128,pattern=^[A-Za-z0-9@._:+][A-Za-z0-9@._:+-]*$"`
	By   string `json:"by,omitempty" doc:"What user is: accountId (Cloud; the default there), name or key (Data Center; name is the default there)." jsonschema:"enum=accountId|name|key"`
}

// userParams is the GET /user query parameter for each identifier kind.
var userParams = map[string]string{"accountId": "accountId", "name": "username", "key": "key"}

// UserLookup reads one user by the identifier given (GET /user?accountId= on Cloud, ?username= or ?key= on Data
// Center): its id and display name, never its e-mail address. An answer for another user is not_found.
// atlassian.jira.issue.update's preview names the users it sets with it, by the identifier they are sent with.
var UserLookup = kit.Op[UserLookupIn, User]{
	ID: "atlassian.jira.user.lookup", Version: 1, Title: "Look up a Jira user", Summary: "Read Jira user {user}",
	Run: func(ctx kit.Ctx, in UserLookupIn) (User, error) {
		kinds := userKinds(Cloud(ctx.Connection()))
		by := in.By
		if by == "" {
			by = kinds[0]
		}
		if !slices.Contains(kinds, by) {
			return User{}, &kit.CallError{Code: problem.InvalidInput, Reason: "input.by: this Jira names users by " + strings.Join(kinds, " or ")}
		}
		var u jUser
		if err := do(ctx, request(ctx, "GET", "/user", kit.Query(userParams[by], in.User)), &u); err != nil {
			return User{}, err
		}
		got := map[string]string{"accountId": u.AccountID, "name": u.Name, "key": u.Key}[by]
		if got != in.User || u.id() == "" {
			return User{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "The user named does not exist."}
		}
		return User{ID: u.id(), Name: u.DisplayName}, nil
	},
}

// empty reports whether a value is empty as Jira stores it: null, "", [] or {}.
func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// matches reports whether the new value want is what the field holds (have): equal scalars (numbers by value); for
// an object, every member want names equal in have (Jira answers a priority, user or option with more members than
// an edit names); for an array, the same elements in any order (Jira's array fields are sets). Empty values match
// each other.
func matches(want, have any) bool {
	if empty(want) || empty(have) {
		return empty(want) && empty(have)
	}
	switch w := want.(type) {
	case map[string]any:
		h, ok := have.(map[string]any)
		if !ok {
			return false
		}
		for k, wv := range w {
			if !matches(wv, h[k]) {
				return false
			}
		}
		return true
	case []any:
		h, ok := have.([]any)
		if !ok || len(h) != len(w) {
			return false
		}
		used := make([]bool, len(h))
		for _, wv := range w {
			found := false
			for i, hv := range h {
				if !used[i] && matches(wv, hv) {
					used[i], found = true, true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	case json.Number:
		h, ok := have.(json.Number)
		if !ok {
			return false
		}
		a, okA := new(big.Rat).SetString(w.String())
		b, okB := new(big.Rat).SetString(h.String())
		return okA && okB && a.Cmp(b) == 0
	default:
		return want == have
	}
}

// renderNew renders a new value as it is sent: each object by its one identifier, with what it names (an allowed
// value's name, a user's display name) when that is known. An identifier the field's allowed values don't hold is
// refused: Jira would refuse it too, and the statement couldn't name it.
func renderNew(m EditField, v any, users map[userRef]string) (string, error) {
	switch x := v.(type) {
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			p, err := renderNew(m, e, users)
			if err != nil {
				return "", err
			}
			parts[i] = p
		}
		return "[" + strings.Join(parts, ", ") + "]", nil
	case map[string]any:
		k, id, ok := ident(x)
		if !ok {
			return renderValue(v), nil
		}
		out := k + " " + quoteValue(id)
		switch {
		case len(m.Allowed) > 0 && (k == "id" || k == "name" || k == "value"):
			var hits []AllowedValue
			for _, a := range m.Allowed {
				if k == "id" && a.ID == id || k != "id" && a.Name == id {
					hits = append(hits, a)
				}
			}
			switch len(hits) {
			case 0:
				return "", kit.FieldError(m.ID, "not one of the field's allowed values (atlassian.jira.issue.field.list lists them)")
			case 1:
			default:
				return "", kit.FieldError(m.ID, "names more than one of the field's allowed values; name it by id")
			}
			if k == "id" {
				out += " (" + quoteValue(hits[0].Name) + ")"
			} else {
				out += " (id " + quoteValue(hits[0].ID) + ")"
			}
		case isUserField(m):
			if n, ok := users[userRef{k, id}]; ok {
				out += " (" + quoteValue(n) + ")"
			} else {
				out += " (name not read)"
			}
		case k == "id" || k == "accountId" || k == "key":
			out += " (name not read)"
		}
		return out, nil
	}
	return renderValue(v), nil
}

// ident is an object's one identifier member and its value as text.
func ident(x map[string]any) (string, string, bool) {
	for _, k := range identKeys {
		switch y := x[k].(type) {
		case string:
			return k, y, true
		case json.Number:
			return k, y.String(), true
		}
	}
	return "", "", false
}

// renderValue renders a value as Jira holds it, for a preview: none for an empty one, text quoted, a number as
// written, an object by its identifier with its name (displayName, name or value) next to it, an array element by
// element; anything else as compact JSON, whose escapes keep it on one line.
func renderValue(v any) string {
	if empty(v) {
		return "none"
	}
	switch x := v.(type) {
	case string:
		return quoteValue(x)
	case json.Number:
		return x.String()
	case bool, float64:
		b, _ := json.Marshal(x)
		return string(b)
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = renderValue(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case map[string]any:
		label := ""
		for _, k := range []string{"displayName", "name", "value"} {
			if s, ok := x[k].(string); ok && s != "" {
				label = s
				break
			}
		}
		// The member an edit names it by: a Cloud user's accountId, an id (priorities, options, versions, issues), a
		// Data Center user's name.
		for _, k := range []string{"accountId", "id", "name", "key", "value"} {
			var id string
			switch y := x[k].(type) {
			case string:
				id = y
			case json.Number:
				id = y.String()
			}
			if id == "" {
				continue
			}
			if label == "" || label == id {
				return k + " " + quoteValue(id)
			}
			return k + " " + quoteValue(id) + " (" + quoteValue(label) + ")"
		}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimSpace(b.String())
}

// quoteValue quotes service or caller text whole for a preview, with Go escapes so newlines and control characters
// can't forge preview lines.
func quoteValue(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return strconv.Quote(s)
}

// updatedText renders the issue's update time: a timestamp as it is, anything else quoted.
func updatedText(s string) string {
	if _, ok := kit.ParseTime(s); ok {
		return s
	}
	return quoteValue(s)
}
