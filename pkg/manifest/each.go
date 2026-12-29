package manifest

import "strings"

// PollEach makes a watch kind's poll a fan-out (23 Poll specs): the executor
// (pkg/pollspec) sends Request first, reads the containers it lists (their ids at List/*/ID), and then sends the
// kind's own request once per container, with the container's id as the argument Arg ({args.<Arg>}). It is for a
// change list the service keeps per container with no listing across them (a chat account's direct conversations).
//
//   - The containers are read in turns, at most Max a poll in id order; a turn through all of them is a cycle.
//     Every container of a cycle is asked from one since value: when the previous cycle started, less a margin
//     (pkg/pollspec), so a message that lands in a container while others are read arrives at its next turn.
//   - The seen-set qualifies each item id by its container, so equal ids in two containers stay apart.
//   - Each delivered page gets the container's id written at Into (a top-level member) by the executor, replacing
//     any member of that name the service sent, so a normaliser keys the page's items by the container the
//     executor asked for, never by what the page says.
//   - A listing cut at its page limit or at the size cap (an answer over watchwire.MaxPageBytes, which the broker
//     answers in part: the containers its first bytes hold whole are read), or listing an id the executor can't
//     use, marks a gap once while it lasts;
//     a container cut at its own page limit marks the poll gap. Every request is a route of the kind's op, so the
//     broker's route check and budget apply to each.
//   - requests_per_poll budgets for Max: at least 1 + Max (the listing and one page per container), and 2 + Max
//     with First.
//   - First, optional, picks which containers a poll reads first: one request whose answer lists recent
//     items with their container (a search sorted newest first). A container with a listed item newer than the
//     cycle's since value that the source hasn't delivered is read in this poll, beside the turns; at least one
//     container a poll still takes its turn, so every cycle ends. Its answer only orders the reads: nothing of it
//     is delivered. It is a route of its own read op (Op), which the ceiling must allow for the source's root;
//     a refused, failed or unreadable answer leaves the poll to the turns alone. It counts in requests_per_poll;
//     with its own rate group (First.RateGroup) it is charged there and the poll's other requests to the kind's,
//     and a poll whose recency group has no budget left skips it (the turns carry the poll).
type PollEach struct {
	// Request lists the containers. It is a route of the kind's op and uses no {cursor.*} placeholder.
	Request PollRequest `json:"request"`
	// List points at the array of containers in the listing's answer ("": the answer is the array; chat actors);
	// ID at a container's id within one.
	List string `json:"list"`
	ID   string `json:"id"`
	// Arg is the argument the container's id fills in the kind's request ({args.<Arg>}).
	Arg string `json:"arg"`
	// Into is the top-level member ("/channel") the executor writes the container's id to on every page it delivers.
	Into string `json:"into"`
	// Max bounds the containers read per poll: 1..64. With more, they take turns (latency grows by the turns).
	Max int `json:"max"`
	// Pages drives the listing's pagination (none or cursor).
	Pages PollPages `json:"pages"`
	// First, when set, picks the containers with recent items to read first (see above).
	First *PollEachFirst `json:"first,omitempty"`
	// Where (chat actors), when set, keeps the listed containers whose value at Pointer (relative to a container)
	// is one of Types and leaves the others unread, as if unlisted (Mattermost: a channel's type, D or G, for the
	// direct conversations among all of the account's channels). A container without the value is left out too.
	Where *StreamEvents `json:"where,omitempty"`
	// At (chat actors), when set, points at a container's latest activity in the listing, in the cursor's since
	// form (Mattermost: a channel's last_post_at): a container whose value is at or after the cycle's since value
	// and newer than every item of it the seen-set holds is read in this poll, out of its turn, as First's recent
	// containers are, newest first. It costs no request (the listing has it). Not with First.
	At string `json:"at,omitempty"`
}

// PollEachFirst is a fan-out's recency request (PollEach.First).
type PollEachFirst struct {
	// Op is the read op (id@version) whose route Request is; it may be another op than the kind's.
	Op string `json:"op"`
	// Request is sent once a poll, unpaged; it uses no {cursor.*} or {args.*} placeholder.
	Request PollRequest `json:"request"`
	// List points at the array of recent items in the answer; ID at an item's container id, Item at its id (as
	// the kind's item.id reads it, for the seen-set) and At at its value in the cursor's since form.
	List string `json:"list"`
	ID   string `json:"id"`
	Item string `json:"item"`
	At   string `json:"at"`
	// RateGroup, when set, is the rate group the recency request draws from instead of the kind's (Slack: a
	// search.messages request is Tier 2, the search group, not history). See GroupRequests.
	RateGroup string `json:"rate_group,omitempty"`
}

// FirstRateGroup returns the rate group a kind's recency request (each.first) is charged to when it is not the
// kind's own, else "".
func FirstRateGroup(w WatchSpec) string {
	if w.Each == nil || w.Each.First == nil || w.Each.First.RateGroup == w.RateGroup {
		return ""
	}
	return w.Each.First.RateGroup
}

// GroupRequests returns how many of a poll's requests_per_poll the kind charges to rate group group: all of them to
// its own group, less the recency request when that has a group of its own (FirstRateGroup), which takes one.
func GroupRequests(w WatchSpec, group string) int {
	rpp := max(w.RequestsPerPoll, 1)
	fg := FirstRateGroup(w)
	switch {
	case fg != "" && group == fg:
		return 1
	case group == w.RateGroup && fg != "":
		return max(rpp-1, 1)
	case group == w.RateGroup:
		return rpp
	}
	return 0
}

// MaxEach is the most containers one fan-out poll reads.
const MaxEach = 64

// watchEach lints a fan-out (PollEach) and the floor rule of a kind's cursor.
func (l *linter) watchEach(p string, w WatchSpec, op Op, ops map[string]Op) {
	if w.Cursor.Floor {
		before, after, star := strings.Cut(w.Cursor.From, "/*")
		if w.Cursor.Kind != CursorSince || w.Cursor.Order == OrderDescending || !star || before != w.Item.List ||
			(after != "" && !strings.HasPrefix(after, "/")) {
			l.add(p+".cursor.floor", "watch_cursor_floor", "floor is for ascending since cursors whose from is inside item.list")
		}
	}
	e := w.Each
	if e == nil {
		return
	}
	p += ".each"
	if len(w.Variants) > 0 {
		// Variants pick a request by the source's arguments; a fan-out's request also takes each.arg, which no
		// source names, and its listing request has no variants, so the two don't combine.
		l.add(p, "watch_each_variants", "a fan-out kind has no variants")
	}
	l.watchRequest(p+".request", e.Request, op)
	if requestUses(e.Request, "{cursor.") {
		l.add(p+".request", "watch_each_request", "the listing request has no cursor to fill")
	}
	if !validPointer(e.List) || e.ID == "" || !validPointer(e.ID) {
		l.add(p, "watch_each_list", "list and id are JSON pointers to the containers (\"\": the listing is the array) and a container's id")
	}
	switch {
	case !argNameRE.MatchString(e.Arg):
		l.add(p+".arg", "watch_each_arg", "arg is an argument name")
	case !requestUses(w.Request, "{args."+e.Arg+"}") || requestUses(e.Request, "{args."+e.Arg+"}"):
		l.add(p+".arg", "watch_each_arg", "the kind's request uses {args.%s} and the listing request doesn't", e.Arg)
	}
	member := strings.TrimPrefix(e.Into, "/")
	listHead, _, _ := strings.Cut(strings.TrimPrefix(w.Item.List, "/"), "/")
	if !strings.HasPrefix(e.Into, "/") || !argNameRE.MatchString(member) || w.Item.List == "" || listHead == member {
		l.add(p+".into", "watch_each_into", "into is a top-level member (/name) outside item.list, which is not the page itself")
	}
	if e.Max < 1 || e.Max > MaxEach {
		l.add(p+".max", "watch_each_max", "max is 1..%d containers", MaxEach)
	}
	if w.RequestsPerPoll < 1+e.Max {
		l.add(p+".max", "watch_each_budget", "requests_per_poll budgets for max: at least 1 + max (the listing and a page a container)")
	}
	if f := e.First; f != nil {
		fp := p + ".first"
		fop, ok := ops[f.Op]
		switch {
		case !ok:
			l.add(fp+".op", "watch_each_first_op", "op %q is not an op of this manifest (id@version)", f.Op)
		case fop.Kind != KindRead:
			l.add(fp+".op", "watch_each_first_op", "the recency request is a route of a read op")
		default:
			l.watchRequest(fp+".request", f.Request, fop)
		}
		if requestUses(f.Request, "{cursor.") || requestUses(f.Request, "{args.") {
			l.add(fp+".request", "watch_each_first_request", "the recency request has no cursor or argument placeholders")
		}
		for _, ptr := range []string{f.List, f.ID, f.Item, f.At} {
			if ptr == "" || !validPointer(ptr) {
				l.add(fp, "watch_each_first_list", "list, id, item and at are JSON pointers")
				break
			}
		}
		if w.RequestsPerPoll < 2+e.Max {
			l.add(p+".max", "watch_each_budget", "requests_per_poll budgets for max with first: at least 2 + max")
		}
		if f.RateGroup != "" {
			if _, ok := l.m.RateGroups[f.RateGroup]; !ok {
				l.add(fp+".rate_group", "watch_rate_group_unknown", "rate group %q is not declared", f.RateGroup)
			}
			// The kind's own group, by its name or by "default" when the kind names none: the gateway reads a kind
			// without a group as "default" and the broker as no group, so the two would count the recency request
			// differently. Leave rate_group out to charge it to the kind's group.
			if f.RateGroup == w.RateGroup || w.RateGroup == "" && f.RateGroup == "default" {
				l.add(fp+".rate_group", "watch_each_first_rate_group", "the recency request's rate group is the kind's own: leave it out")
			}
		}
	}
	switch e.Pages.Style {
	case PagesNone, PagesCursor:
		l.watchPages(p+".pages", e.Pages, false)
	default:
		l.add(p+".pages", "watch_each_pages", "a listing pages by none or cursor")
	}
	if w.Cursor.Kind != CursorSince || w.Cursor.Order == OrderDescending {
		l.add(p, "watch_each_cursor", "a fan-out runs an ascending since cursor")
	}
	if e.Where != nil && !validEventFilter(e.Where) {
		l.add(p+".where", "watch_each_where", "a filter names a JSON pointer and distinct, non-empty values")
	}
	if e.At != "" && (!validPointer(e.At) || e.First != nil) {
		l.add(p+".at", "watch_each_at", "at is a JSON pointer into a listed container, and a fan-out with first has none")
	}
	if w.Stream != "" && w.StreamMatch == nil {
		l.add(p, "watch_each_stream", "a fan-out kind's stream needs a stream match: a streamed page names no container the executor asked for")
	}
}
