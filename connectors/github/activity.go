package github

import (
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/kit/longread"
)

// RepoActivityListIn is what github.repo.activity.list takes.
type RepoActivityListIn struct {
	RepoRef
	longread.Input
}

// RepoActivityList reads everything written or changed in a repository since a time (39-long-reads.md): issues, pull
// requests with their reviews, comments, and review comments on code, by the time of the last change.
//
// GitHub doesn't document that a review changes the time of its pull request, nor that a pull request's reviews keep
// their order. Without the first, a pull request with a new review may not come at all, so every answer says that reviews
// may be missing. The argument is that sign.
var RepoActivityList = repoActivityList(longread.Gap{What: longread.GapReviews})

const repoActivityID = "github.repo.activity.list"

func repoActivityList(unproven ...longread.Gap) kit.AnyOp {
	return kit.Op[RepoActivityListIn, longread.Output]{
		ID: repoActivityID, Version: 1, Title: "Read a repository's activity since a time",
		Summary: "Read everything written in {owner}/{name} since {since}",
		Targets: repoTargets, RuleFields: func(in RepoActivityListIn) map[string][]string { return in.ruleFields() },
		Preview: func(ctx kit.Ctx, in RepoActivityListIn) (kit.Preview, error) {
			return longread.Preview(ctx, in.Input, activityReader(in.RepoRef, unproven))
		},
		Run: func(ctx kit.Ctx, in RepoActivityListIn) (longread.Output, error) {
			return longread.Read(ctx, in.Input, activityReader(in.RepoRef, unproven))
		},
	}
}

func activityReader(repo RepoRef, unproven []longread.Gap) longread.Reader[activityAt] {
	return longread.Reader[activityAt]{
		Op: repoActivityID, Place: longread.Place{Type: ItemRepo, ID: repo.full()},
		Always: func(longread.Window) []longread.Gap {
			return append([]longread.Gap{{What: longread.GapDeletions}, {What: longread.GapReviewChanges},
				{What: longread.GapOtherContent, Kinds: []string{"commits", "commit_comments", "discussions", "releases", "files",
					"labels", "assignees", "state_events", "reactions"}}},
				unproven...)
		},
		Begin: func(w longread.Window) (activityAt, error) {
			var s activityAt
			for i := range s.Lists {
				s.Lists[i].At = w.Since.Truncate(time.Second)
			}
			return s, nil
		},
		Step: func(t *longread.Turn[activityAt]) error { return (&activity{t: t, repo: repo}).read() },
	}
}

// activityLists are GitHub's lists of a whole repository that can be sorted by the last change. Items of one second are
// given in the order of the lists.
var activityLists = [3]string{
	"/repos/{owner}/{name}/issues", // with pull requests
	"/repos/{owner}/{name}/issues/comments",
	"/repos/{owner}/{name}/pulls/comments",
}

// activityAt is a position in a repository.
type activityAt struct {
	Lists [len(activityLists)]listAt `json:"l"`
	Pull  *pullAt                    `json:"p,omitempty"` // the pull request whose reviews go on
	// Cap is the time up to which the read can be sure of the lists, once it gave an item newer than that: such an item
	// moves the position past others that GitHub may show late.
	Cap time.Time `json:"c,omitzero"`
}

// listAt is a position in one list: every item that changed before At is done, and those of that second up to ID.
type listAt struct {
	At time.Time `json:"t"`
	ID int64     `json:"i,omitempty"`
	// Walk: the second At and the one before it hold more than one answer. The list is gone through by number then, and
	// Off is how many of its items since one second before At are done.
	Walk bool `json:"w,omitempty"`
	Off  int  `json:"o,omitempty"`
	Per  int  `json:"p,omitempty"` // on a walk: the size of GitHub's pages, where it gives fewer than asked for
	// An item too large to read has no time, so a later request may meet it again. Big is how many of them are done
	// before the first item of At; Last and Second count, on a walk, those since the last readable item and since the last
	// one before At.
	Big    int `json:"b,omitempty"`
	Last   int `json:"n,omitempty"`
	Second int `json:"m,omitempty"`
}

// after is the position behind everything that changed before at.
func (l listAt) after(at time.Time) listAt {
	next := listAt{At: at}
	if l.Walk {
		next.Big = l.Last
		if !at.Add(-time.Second).After(l.At) {
			next.Big = l.Second
		}
	}
	return next
}

// tooLarge is the position behind one more item that can't be read, and whether an earlier request has met it.
func (l listAt) tooLarge() (listAt, bool) {
	met := l.Big > 0
	if met {
		l.Big--
	}
	l.Off++
	l.Last++
	l.Second++
	return l, met
}

// change is an item of a list, with the position behind it.
type change struct {
	at    time.Time
	id    int64
	item  longread.Item
	pull  bool
	big   bool // too large to read
	after listAt
}

// look is one answer of a list.
type look struct {
	changes []change
	done    bool      // nothing more was in the list
	tail    listAt    // the position behind changes
	horizon time.Time // when GitHub was asked, less the tolerance
}

// activity reads one page of a repository.
type activity struct {
	t    *longread.Turn[activityAt]
	repo RepoRef
}

func (a *activity) read() error {
	t := a.t
	s := t.State()
	if s.Pull != nil {
		if err := a.reviews(); err != nil {
			return err
		}
		s = t.State()
	}
	var looks [len(activityLists)]*look
	for {
		next, l := 0, (*look)(nil) // the list with the oldest change, and its answer
		for i := range looks {
			for looks[i] == nil || len(looks[i].changes) == 0 && !looks[i].done {
				got, err := a.look(i, s.Lists[i])
				if err != nil {
					return err
				}
				looks[i] = got
				if len(got.changes) == 0 {
					s.pass(i, got)
					t.Move(s, "")
				}
			}
			if in := looks[i]; len(in.changes) > 0 && (l == nil || in.changes[0].at.Before(l.changes[0].at)) {
				next, l = i, in
			}
		}
		if l == nil {
			until := looks[0].horizon
			for _, l := range looks {
				until = earlier(until, l.horizon)
			}
			t.End(earlier(until, s.Cap))
			return nil
		}
		c := l.changes[0]
		l.changes = l.changes[1:]
		s.Lists[next] = c.after
		s.cap(c.at, l.horizon)
		if err := a.give(next, c, s); err != nil {
			return err
		}
		if len(l.changes) == 0 {
			s = t.State()
			s.pass(next, l)
			t.Move(s, "")
		}
		s = t.State()
	}
}

// pass moves list i behind an answer whose items are all given.
func (s *activityAt) pass(i int, l *look) {
	s.Lists[i] = l.tail
	s.cap(l.tail.At, l.horizon)
}

func (s *activityAt) cap(at, horizon time.Time) {
	if at.After(horizon) {
		s.Cap = earlier(horizon, s.Cap)
	}
}

// earlier returns the earlier time, where b may be unset.
func earlier(a, b time.Time) time.Time {
	if !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// give puts c on the page, and a pull request's reviews after it.
func (a *activity) give(list int, c change, s activityAt) error {
	t := a.t
	switch {
	case c.big:
		if list == 0 { // it may be a pull request, whose reviews nobody can ask for then
			t.Sign(longread.Gap{What: longread.GapReviews})
		}
		t.TooLarge(s, "", s.Lists[list].At)
		return nil
	case !c.pull:
		return t.Give(c.item, s, "")
	}
	s.Pull = &pullAt{Number: c.item.Number, ID: c.item.ID}
	if err := t.Give(c.item, s, c.item.ID); err != nil {
		return err
	}
	return a.reviews()
}

// look asks list i for what comes behind l. It asks from one second before the last time read, never for a second page, so
// an item that changes meanwhile moves to the end and nothing slips past.
func (a *activity) look(i int, l listAt) (*look, error) {
	if l.Walk {
		return a.walk(i, l)
	}
	out := &look{horizon: a.t.Horizon(), tail: l}
	list, more, err := a.fetch(i, &l)
	if errors.Is(err, longread.ErrItemTooLarge) {
		l.Walk = true
		return a.walk(i, l)
	}
	if err != nil {
		return nil, err
	}
	var last time.Time
	if more {
		if last = list[len(list)-1].at; !last.After(l.At) {
			a.t.Sign(longread.Gap{What: longread.GapSameSecond, Time: l.At})
			l.Walk = true
			return a.walk(i, l)
		}
	}
	for _, c := range list {
		// The last second of a full answer may go on behind it.
		if c.at.Before(l.At) || c.at.Equal(l.At) && c.id <= l.ID || more && !c.at.Before(last) {
			continue
		}
		c.after = listAt{At: c.at, ID: c.id}
		if c.at.Equal(l.At) {
			c.after.Big = l.Big
		}
		out.changes = append(out.changes, c)
	}
	slices.SortStableFunc(out.changes, func(x, y change) int {
		if d := x.at.Compare(y.at); d != 0 {
			return d
		}
		return cmpID(x.id, y.id)
	})
	out.done = !more
	if n := len(out.changes); more {
		out.tail = l.after(last)
	} else if n > 0 {
		out.tail = out.changes[n-1].after
	}
	return out, nil
}

// walk goes through the second l.At by number, in GitHub's order. An item before the position that changes meanwhile moves
// the others up, so what stands behind l.At where the walk ends may follow one that nobody saw.
func (a *activity) walk(i int, l listAt) (*look, error) {
	out := &look{horizon: a.t.Horizon()}
	list, more, err := a.fetch(i, &l)
	if errors.Is(err, longread.ErrItemTooLarge) {
		next, met := l.tooLarge()
		if out.tail = next; !met {
			out.changes = []change{{at: l.At, big: true, after: next}}
		}
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, c := range list {
		if c.at.After(l.At) {
			a.t.Sign(longread.Gap{What: longread.GapSameSecond, Time: l.At})
			out.tail = l.after(c.at)
			return out, nil
		}
		l.Off++
		l.Last = 0
		if c.at.Before(l.At) {
			l.Second = 0
			continue
		}
		l.Big = 0
		if c.id > l.ID {
			c.after = l
			out.changes = append(out.changes, c)
		}
	}
	if !more {
		a.t.Sign(longread.Gap{What: longread.GapSameSecond, Time: l.At})
	}
	out.tail, out.done = l, !more
	return out, nil
}

func cmpID(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// fetch asks list i for its items since one second before l.At, on a walk but for the first l.Off of them. more says that
// others follow; then there is at least one.
func (a *activity) fetch(i int, l *listAt) (list []change, more bool, err error) {
	since := l.At.Add(-time.Second).UTC().Format(time.RFC3339)
	for {
		off, came := 0, 0
		if l.Walk {
			off = l.Off
		}
		size, err := a.t.Fetch(pageSize(l.Per), func(size int) error {
			opts := []kit.RequestOption{a.repo.path(), kit.Query("sort", "updated"), kit.Query("direction", "asc"),
				kit.Query("since", since), kit.Query("per_page", size)}
			if i == 0 {
				opts = append(opts, kit.Query("state", "all"))
			}
			if page := off/size + 1; page > 1 {
				opts = append(opts, kit.Query("page", page))
			}
			var err error
			list, more, err = a.ask(i, size, l.At, opts)
			came = len(list)
			list = list[min(off%size, came):]
			return err
		})
		switch {
		case err != nil || !more:
			return list, more, err
		case came == 0:
			return nil, false, errEmptyPage
		case l.Per == 0 && came < size:
			l.Per = came // page numbers count such pages
			if off >= min(size, came) {
				continue // so this wasn't the page with the position
			}
		}
		if len(list) > 0 {
			return list, more, nil
		}
		l.Off = (off/size + 1) * size // the rest of this page isn't shown
	}
}

// maxPage is GitHub's largest page.
const maxPage = 100

// pageSize is the size to ask for, where per is what GitHub gave instead of more, 0 for none.
func pageSize(per int) int {
	if per > 0 {
		return per
	}
	return maxPage
}

var errEmptyPage = &kit.Error{Class: kit.ErrTransient, Message: "GitHub gave an empty page in the middle of a list"}

func (a *activity) ask(i, size int, from time.Time, opts []kit.RequestOption) ([]change, bool, error) {
	var issues []ghIssue
	var comments []ghActivityComment
	out := any(&comments)
	if i == 0 {
		out = &issues
	}
	more, err := a.get(activityLists[i], size, out, func() int { return len(issues) + len(comments) }, opts...)
	if err != nil {
		return nil, false, err
	}
	var list []change
	for _, is := range issues {
		list = append(list, is.change())
	}
	for _, c := range comments {
		list = append(list, c.change(i))
	}
	before := from // of the first one the position's, or it would count as read before
	for j := range list {
		c := &list[j]
		if c.at.IsZero() || c.id <= 0 { // withheld when it is given, behind the items of the second it stands in
			c.at, c.id, c.item = before, math.MaxInt64, longread.Item{}
			c.pull = false
		}
		before = c.at
	}
	return list, more, nil
}

// get sends a list request. more says that the list goes on behind the answer.
func (a *activity) get(path string, size int, out any, got func() int, opts ...kit.RequestOption) (more bool, err error) {
	opts = append(opts, kit.Header("Accept", "application/vnd.github+json"), kit.Header("X-GitHub-Api-Version", APIVersion))
	resp, err := a.t.DoRaw(a.t.Request("GET", path, opts...))
	if err != nil {
		return false, classify(err)
	}
	if err := a.t.Decode(resp, out); err != nil {
		return false, classify(err)
	}
	return got() >= size || nextPage(resp) != "", nil
}

func (is ghIssue) change() change {
	at, _ := stamp(is.UpdatedAt)
	c := change{at: at, id: is.ID, pull: is.PullRequest != nil && is.Number > 0, item: longread.Item{Type: ItemIssue, ID: itemID(is.ID),
		Version: is.UpdatedAt, Kind: "issue", Number: is.Number, ChangedAt: at, Author: is.User.Login,
		AuthorAssociation: is.AuthorAssociation, Title: is.Title, State: is.State, URL: is.HTMLURL}}
	c.item.At, _ = stamp(is.CreatedAt)
	if is.PullRequest != nil {
		c.item.Kind = "pull"
	}
	if is.Body != nil {
		c.item.Text = *is.Body
	}
	return c
}

// ghActivityComment is a comment on an issue or a pull request, or a review comment on code.
type ghActivityComment struct {
	ghComment
	PullRequestURL string `json:"pull_request_url"`
}

func (gc ghActivityComment) change(list int) change {
	at, _ := stamp(gc.UpdatedAt)
	c := change{at: at, id: gc.ID, item: longread.Item{Type: ItemComment, ID: itemID(gc.ID), Version: gc.UpdatedAt, Kind: "comment",
		Number: numberIn(gc.IssueURL), ChangedAt: at, Author: gc.User.Login, AuthorAssociation: gc.AuthorAssociation,
		Text: gc.Body, URL: gc.HTMLURL}}
	c.item.At, _ = stamp(gc.CreatedAt)
	if list == 2 {
		c.item.Type, c.item.Kind, c.item.Number = ItemReviewComment, "review_comment", numberIn(gc.PullRequestURL)
	}
	return c
}

func itemID(id int64) string { return strconv.FormatInt(id, 10) }

// numberIn is the number at the end of an issue's or a pull request's REST URL, 0 for anything else.
func numberIn(u string) int {
	n, err := strconv.Atoi(u[strings.LastIndexByte(u, '/')+1:])
	if err != nil || n < 1 {
		return 0
	}
	return n
}

// pullAt is how far a pull request's reviews were looked through. GitHub lists them by page number only, oldest first.
type pullAt struct {
	Number int    `json:"n"`
	ID     string `json:"i"` // the pull request's, as the page gave it
	Seen   int    `json:"s,omitempty"`
	Per    int    `json:"p,omitempty"` // the size of GitHub's pages, where it gives fewer than asked for
	Last   int64  `json:"l,omitempty"` // the id of review number Seen, 0 when that one couldn't be read
	Again  bool   `json:"a,omitempty"` // the reviews shifted once, and are looked through from the start
}

// reviews gives the reviews of the open pull request that were submitted since the read's start.
func (a *activity) reviews() error {
	t := a.t
	since := t.Window().Since.Truncate(time.Second)
	for {
		s := t.State()
		p := s.Pull
		if p == nil {
			return nil
		}
		var list []ghReview
		var first int // the number of reviews before the answer
		var more bool
		var per int
		_, err := t.Fetch(pageSize(p.Per), func(size int) (err error) {
			var page int
			page, per = reviewPage(p.Seen, size)
			first, list = (page-1)*per, nil
			more, err = a.get("/repos/{owner}/{name}/pulls/{number}/reviews", per, &list, func() int { return len(list) },
				a.repo.path(p.Number), kit.Query("per_page", per), kit.Query("page", page))
			return err
		})
		var se *kit.Error
		switch {
		case errors.Is(err, longread.ErrItemTooLarge):
			before := s.Lists[0].At
			p.Seen, p.Last = p.Seen+1, 0
			t.TooLarge(s, p.ID, before)
			continue
		case errors.As(err, &se) && se.Class == kit.ErrNotFound: // gone; when it is the repository, the next list says so
			s.Pull = nil
			t.Move(s, "")
			return nil
		case err != nil:
			return err
		}
		if more && p.Per == 0 && len(list) > 0 && len(list) < per {
			p.Per = len(list) // page numbers count such pages
			if p.Seen >= min(per, len(list)) {
				t.Move(s, p.ID)
				continue // so this wasn't the page with the position
			}
		}
		from := p.Seen - first
		if p.Seen > 0 {
			at := slices.IndexFunc(list, func(r ghReview) bool { return r.ID == p.Last })
			switch {
			case p.Last != 0 && at == from-1 && from > 0:
			case p.Last != 0 && from > 0 && !p.Again:
				p.Seen, p.Last, p.Again = 0, 0, true
				t.Move(s, p.ID)
				continue
			default: // shifted twice, or nothing to compare with
				t.Sign(longread.Gap{What: longread.GapReviews, IDs: []string{p.ID}})
				if p.Last != 0 && at >= 0 {
					from = at + 1
				}
			}
		}
		from = min(from, len(list))
		p.Seen = first + from
		rest := list[from:]
		if len(rest) == 0 {
			if more && len(list) == 0 {
				return errEmptyPage
			}
			if more { // the rest of this page isn't shown
				p.Seen, p.Last, s.Pull = first+per, 0, p
				t.Move(s, p.ID)
				continue
			}
			s.Pull = nil
			t.Move(s, "")
			return nil
		}
		for i, r := range rest {
			within := p.ID
			s.Pull = p
			p.Seen, p.Last = p.Seen+1, r.ID
			if i == len(rest)-1 && !more {
				s.Pull, within = nil, ""
			}
			at, ok := stamp(r.SubmittedAt)
			switch {
			case r.SubmittedAt == "" && r.State == "PENDING", ok && at.Before(since):
				t.Move(s, within) // the caller's own draft, or an old one
			default:
				if r.ID <= 0 {
					at = time.Time{}
				}
				if err := t.Give(r.item(p, at), s, within); err != nil {
					return err
				}
			}
		}
	}
}

func (r ghReview) item(p *pullAt, at time.Time) longread.Item {
	return longread.Item{Type: ItemReview, ID: itemID(r.ID), Kind: "review", Parent: p.ID, Number: p.Number, At: at,
		Author: r.User.Login, AuthorAssociation: r.AuthorAssociation, Text: r.Body, State: r.State, URL: r.HTMLURL}
}

// reviewPage returns the page and its size, at most most, that has review number seen in it and the most new ones behind
// it. Where no size has room for both, it is the page of the next review.
func reviewPage(seen, most int) (page, per int) {
	if seen == 0 || most == 1 {
		return seen + 1, max(1, most)
	}
	gain := -1
	for size := most; size > 1 && size > most/2; size-- {
		if n := (seen-1)/size + 1; n*size-seen > gain {
			gain, page, per = n*size-seen, n, size
		}
	}
	if gain <= 0 {
		return seen + 1, 1
	}
	return page, per
}
