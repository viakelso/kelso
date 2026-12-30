package notion

import (
	"encoding/json"
	"slices"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// Watch kind (09 Watch specs, 23 Per connector). The broker polls with the manifest's fixed search; this side
// canonicalises a watch's arguments at the gateway and turns the raw pages of an accepted batch into events. It
// sends nothing.
//
//	notion.page.changed   pages shared with the integration whose last edit time moved: page.created, page.updated
//	                      (document class, 900 s)
//
// Notion's search has no time filter, only a sort by last edit time, so the poll is a descending since listing:
// newest edit first, pages followed until an item older than the cursor (the manifest's cursor.order: descending), the cursor
// at the newest edit time minus a minute's overlap (Notion keeps edit times to the minute). Changes are coarse:
// a page's edits within one minute are one version and one event, Notion doesn't say what changed (changes is
// empty), comments don't move a page's edit time, and search doesn't list pages in the trash, so the kind reports no
// deletions. The search spans everything shared with the integration: the watch takes no arguments, and an app
// that wants one database filters events by item.parent.

// Watch kind names, item type and event types.
const (
	KindPageChanged = "notion.page.changed"
	ItemPage        = "notion.page"

	EventCreated = "page.created"
	EventUpdated = "page.updated"
)

// Watches returns the connector's watch kinds, equal to the manifest's watches section.
func Watches() []kit.WatchKind { return []kit.WatchKind{PageChanged{}} }

// PageChanged is the watch kind notion.page.changed.
type PageChanged struct{}

var _ kit.WatchKind = PageChanged{}

// pageChangedArgs is the JSON Schema of the watch's arguments: none.
const pageChangedArgs = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"description":"No arguments: the watch covers every page shared with the integration.",` +
	`"properties":{},"additionalProperties":false}`

// Spec implements kit.WatchKind.
func (PageChanged) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindPageChanged, Op: "notion.page.search@1", Item: ItemPage,
		Args: json.RawMessage(pageChangedArgs), Events: []string{EventCreated, EventUpdated}}
}

// Canonicalize implements kit.WatchKind: the kind takes no arguments, and the canonical form is the empty object.
func (PageChanged) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	if len(args) != 0 {
		return nil, invalid("a Notion page watch takes no arguments; it covers every page shared with the integration")
	}
	return map[string]any{}, nil
}

// Normalize implements kit.WatchKind: one event per page of a search answer, oldest edit first (the search answers
// newest first). A page whose creation time is its last edit time is page.created, any other page.updated. Items
// that are not pages are skipped; pages without a valid id or edit time are unusable (kit.UnusableItem). A non-2xx page
// fails like a call (classified, never quoting the page).
func (PageChanged) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	resp := &kit.Response{Status: page.Status, Header: page.Header, Body: page.Body}
	if resp.Status == 0 {
		resp.Status = 200
	}
	if se := ErrorFor(resp, now(ctx)); se != nil {
		return nil, se
	}
	var raw struct {
		Results []json.RawMessage `json:"results"`
	}
	if err := json.Unmarshal(page.Body, &raw); err != nil {
		return nil, kit.ErrUpstreamBody
	}
	out := make([]kit.Event, 0, len(raw.Results))
	for _, r := range raw.Results {
		var p nPage
		if json.Unmarshal(r, &p) != nil {
			out = append(out, kit.UnusableItem())
			continue
		}
		if ev, ok := pageEvent(p); ok {
			out = append(out, ev)
		}
	}
	slices.Reverse(out)
	slices.SortStableFunc(out, func(a, b kit.Event) int { return a.Time.Compare(b.Time) })
	return out, nil
}

// pageEvent builds the event of one page of a search answer.
func pageEvent(p nPage) (kit.Event, bool) {
	if p.Object != "page" {
		return kit.Event{}, false
	}
	edited, err := time.Parse(time.RFC3339Nano, p.LastEditedTime)
	if err != nil || !isID(p.ID) {
		return kit.UnusableItem(), true
	}
	item := projectPage(p)
	body, err := json.Marshal(item)
	if err != nil {
		return kit.UnusableItem(), true
	}
	ev := kit.Event{
		Type:    EventUpdated,
		Subject: kit.Subject{Type: ItemPage, ID: p.ID, URL: item.URL, Title: item.Title},
		Version: p.LastEditedTime,
		Time:    edited.UTC(),
		Item:    body,
	}
	if created, err := time.Parse(time.RFC3339Nano, p.CreatedTime); err == nil && created.Equal(edited) {
		ev.Type = EventCreated
	}
	if who := p.LastEditedBy.ID; isID(who) {
		ev.Actor = &kit.Actor{ID: who}
	}
	return ev, true
}
