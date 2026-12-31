package conformance

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/kit/longread"
	"viakelso.com/kelso/pkg/manifest"
)

// board is a service with posts and replies, both listed oldest first after a time and an id.
type board struct {
	posts []post
	n     int
}

type post struct {
	ID      string    `json:"id"`
	Parent  string    `json:"parent,omitempty"`
	At      time.Time `json:"at"`
	Text    string    `json:"text"`
	Replies int       `json:"replies"`
}

func (b *board) Backend() *Backend {
	return &Backend{Client: &http.Client{Transport: roundTrip(b.serve)}, Credential: canary.GitHubPAT("long-read")}
}

func (b *board) Write(parent string, at time.Time, size int) LongReadItem {
	b.n++
	p := post{ID: "p" + strconv.Itoa(b.n), Parent: parent, At: at, Text: strings.Repeat("x", size)}
	b.posts = append(b.posts, p)
	return LongReadItem{ID: p.ID}
}

func (b *board) Edit(id string, _ time.Time) {
	for i := range b.posts {
		if b.posts[i].ID == id {
			b.posts[i].Text += " (edited)"
		}
	}
}

func (b *board) Remove(id string) {
	b.posts = slices.DeleteFunc(b.posts, func(p post) bool { return p.ID == id || p.Parent == id })
}

// Versions: a post has none.
func (b *board) Versions() map[string]LongReadVersion { return nil }

func (b *board) serve(req *http.Request) (*http.Response, error) {
	q := req.URL.Query()
	parent := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, "/v1/posts/"), "/replies")
	if strings.HasPrefix(req.URL.Path, "/v1/boards/") {
		parent = ""
	} else if !slices.ContainsFunc(b.posts, func(p post) bool { return p.ID == parent }) {
		return answer(http.StatusNotFound, nil), nil
	}
	after, err := time.Parse(time.RFC3339Nano, q.Get("after"))
	if err != nil {
		return answer(http.StatusBadRequest, nil), nil
	}
	size, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	list := []post{}
	for _, p := range b.posts {
		if p.Parent != parent || cmp.Or(p.At.Compare(after), strings.Compare(p.ID, q.Get("after_id"))) <= 0 {
			continue
		}
		for _, r := range b.posts {
			if r.Parent == p.ID {
				p.Replies++
			}
		}
		if q.Get("text") == "no" {
			p.Text = ""
		}
		list = append(list, p)
	}
	slices.SortFunc(list, func(x, y post) int { return cmp.Or(x.At.Compare(y.At), strings.Compare(x.ID, y.ID)) })
	list = list[min(offset, len(list)):]
	body, err := json.Marshal(list[:min(size, len(list))])
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(string(body)))}, err
}

type boardIn struct {
	Board string `json:"board" kelso:"summary,target" doc:"The board"`
	Kind  string `json:"kind,omitempty" doc:"Which posts"`
	longread.Input
}

// boardPlace is a position in the board: behind a post, and behind a reply of it while its thread is open.
type boardPlace struct {
	At      time.Time `json:"a"`
	ID      string    `json:"i,omitempty"`
	Open    bool      `json:"o,omitempty"`
	ReplyAt time.Time `json:"ra,omitzero"`
	ReplyID string    `json:"ri,omitempty"`
	Offset  int       `json:"n,omitempty"` // of the mistake "offset" only
}

// boardOp reads a board. mistake makes one that the suite has to find.
func boardOp(mistake string) kit.AnyOp {
	return kit.Op[boardIn, longread.Output]{
		ID: "demo.board.activity.list", Version: 1, Title: "Read a board", Summary: "Read {board} since {since}",
		Targets: kit.Targets{"board": func(_ kit.Ctx, v string) (string, error) { return v, nil }},
		Preview: func(ctx kit.Ctx, in boardIn) (kit.Preview, error) {
			if mistake == "no preview" {
				return kit.Preview{Text: "Reads a board"}, nil
			}
			r := boardReader(ctx, in, mistake)
			if mistake == "no option" {
				r.OptionName = ""
			}
			return longread.Preview(ctx, in.Input, r)
		},
		Run: func(ctx kit.Ctx, in boardIn) (longread.Output, error) {
			out, err := longread.Read(ctx, in.Input, boardReader(ctx, in, mistake))
			if mistake == "no signs" {
				out.NotCovered = slices.DeleteFunc(out.NotCovered, func(g longread.Gap) bool { return g.What == longread.GapTooLarge })
			}
			return out, err
		},
	}
}

func boardReader(ctx kit.Ctx, in boardIn, mistake string) longread.Reader[boardPlace] {
	return longread.Reader[boardPlace]{
		Op: "demo.board.activity.list", Place: longread.Place{Type: "demo.board", ID: in.Board},
		Option: in.Kind, OptionName: "kind",
		Always: func(w longread.Window) []longread.Gap {
			return []longread.Gap{{What: longread.GapThreadsBefore, Time: w.Since}, {What: longread.GapDeletions}}
		},
		Begin: func(w longread.Window) (boardPlace, error) { return boardPlace{At: w.Since}, nil },
		Step:  func(t *longread.Turn[boardPlace]) error { return boardStep(ctx, t, in.Board, mistake) },
	}
}

const boardList = "/boards/{board}/posts"

func boardStep(ctx kit.Ctx, t *longread.Turn[boardPlace], name, mistake string) error {
	fetch := func(path, of string, at time.Time, id string, offset int) (list []post, more bool, err error) {
		if id != "" && (mistake == "time only" && path == boardList || mistake == "time only in threads" && path != boardList) {
			at, id = at.Add(1), ""
		}
		ask := func(size int, text string) error {
			list = nil
			opts := []kit.RequestOption{kit.Path(of), kit.Query("after", at.Format(time.RFC3339Nano)), kit.QueryIf("after_id", id),
				kit.Query("limit", size), kit.QueryIf("text", text), kit.QueryIf("offset", offset)}
			if mistake == "own requests" {
				return ctx.Do(ctx.Request("GET", path, opts...), &list)
			}
			return t.Do(t.Request("GET", path, opts...), &list)
		}
		size, err := t.Fetch(50, func(size int) error { return ask(size, "") })
		if errors.Is(err, longread.ErrItemTooLarge) {
			if err := ask(1, "no"); err != nil {
				return nil, false, err
			}
			if len(list) == 1 {
				list[0].Text = tooLarge
			}
			return list, true, nil
		}
		return list, len(list) == size, err
	}
	s := t.State()
	if s.Open {
		return boardThread(t, s, fetch, mistake)
	}
	list, more, err := fetch(boardList, name, s.At, s.ID, s.Offset)
	if err != nil {
		return err
	}
	for _, p := range list {
		if p.At.After(t.Window().Until) {
			t.End(t.Window().Until)
			return nil
		}
		before := s.At
		s = boardPlace{At: p.At, ID: p.ID, Open: p.Replies > 0}
		if mistake == "read ahead" {
			s.At, s.ID = list[len(list)-1].At, list[len(list)-1].ID
		}
		if mistake == "offset" {
			s = boardPlace{At: t.Window().Since, Offset: t.State().Offset + 1}
		}
		within := ""
		if s.Open {
			within = p.ID
		}
		if p.Text == tooLarge {
			t.TooLarge(s, within, before)
		} else if err := t.Give(boardItem(p), s, within); err != nil {
			return err
		}
		for s.Open {
			if err := boardThread(t, t.State(), fetch, mistake); err != nil {
				return err
			}
			s = t.State()
		}
	}
	if !more {
		t.End(t.Window().Until)
	}
	return nil
}

// tooLarge stands for the text of a post that can't be read.
const tooLarge = "\x00too large"

func boardThread(t *longread.Turn[boardPlace], s boardPlace,
	fetch func(path, of string, at time.Time, id string, offset int) ([]post, bool, error), mistake string) error {
	closed := boardPlace{At: s.At, ID: s.ID}
	list, more, err := fetch("/posts/{post}/replies", s.ID, s.ReplyAt, s.ReplyID, 0)
	var se *kit.Error
	if errors.As(err, &se) && se.Class == kit.ErrNotFound {
		t.Move(closed, "")
		return nil
	}
	if err != nil {
		return err
	}
	for i, p := range list {
		if p.At.After(t.Window().Until) {
			more = false
			break
		}
		before := s.ReplyAt
		if before.IsZero() {
			before = s.At
		}
		s.ReplyAt, s.ReplyID = p.At, p.ID
		next, within := s, s.ID
		if i == len(list)-1 && !more || mistake == "cut thread" {
			next, within = closed, ""
		}
		if p.Text == tooLarge {
			t.TooLarge(next, within, before)
		} else if err := t.Give(boardItem(p), next, within); err != nil {
			return err
		}
	}
	if !more && t.State().Open {
		t.Move(closed, "")
	}
	return nil
}

func boardItem(p post) longread.Item {
	kind := "message"
	if p.Parent != "" {
		kind = "reply"
	}
	return longread.Item{Type: "demo.post", ID: p.ID, Kind: kind, Parent: p.Parent, At: p.At, Text: p.Text}
}

func boardRead(mistake string) LongRead {
	m := base()
	m.Ops = []manifest.Op{{ID: "demo.board.activity.list", Version: 1, Kind: "read", Risk: 1, Background: true,
		LongRead: mistake != "no mark", Routes: []manifest.Route{
			{Method: "GET", Path: boardList}, {Method: "GET", Path: "/posts/{post}/replies"},
		}}}
	return LongRead{
		Manifest: m, Op: boardOp(mistake), New: func() LongReadService { return &board{} },
		Place: map[string]any{"board": "b1"}, Other: map[string]any{"board": "b2"},
		Option: "kind", Value: "all",
		Excused: func(since time.Time, gaps []longread.Gap, it LongReadItem) bool {
			return it.Parent != "" && it.ParentAt.Before(since) &&
				slices.ContainsFunc(gaps, func(g longread.Gap) bool { return g.What == longread.GapThreadsBefore })
		},
	}
}

func TestLongRead(t *testing.T) {
	lr := boardRead("")
	if problems := kit.CheckOp(lr.Op); len(problems) > 0 {
		t.Fatal(problems)
	}
	RunLongRead(t, lr)
}

// versioned is a board whose posts have a version.
type versioned struct {
	board
	versions map[string]LongReadVersion
}

func (v *versioned) Versions() map[string]LongReadVersion { return v.versions }

// An item that came, but not as it was after its last change, is a loss too, unless the change is newer than the read.
func TestLongReadSuiteLooksForTheLastChange(t *testing.T) {
	at := longReadEpoch.Add(time.Minute)
	for name, c := range map[string]struct {
		changed time.Time
		given   string
		found   bool
	}{
		"the last version":  {at, "2", false},
		"the one before it": {at, "1", true},
		"a later change":    {at.Add(time.Hour), "1", false},
	} {
		v := &versioned{versions: map[string]LongReadVersion{"p1": {Version: "2", At: c.changed}}}
		r := &longReadRun{lr: boardRead(""), svc: v, items: []LongReadItem{{ID: "p1", At: longReadEpoch}}}
		out := longread.Output{Items: []longread.Item{{ID: "p1", Version: c.given}}}
		out.Since, out.CoveredUntil = longReadEpoch, at.Add(time.Minute)
		if r.missing(r.items, []longread.Output{out}); (len(r.problems) > 0) != c.found {
			t.Errorf("%s: %v", name, r.problems)
		}
	}
}

// The suite finds the mistakes a long read is likely to have. Without this a check that never fails would pass for one.
func TestLongReadSuiteFindsMistakes(t *testing.T) {
	for _, mistake := range []string{"offset", "read ahead", "cut thread", "own requests", "no signs", "time only", "time only in threads",
		"no preview", "no option", "no mark"} {
		t.Run(mistake, func(t *testing.T) {
			var found []string
			for _, c := range longReadChecks {
				found = append(found, c.run(boardRead(mistake))...)
			}
			if len(found) == 0 {
				t.Fatal("not found")
			}
			t.Log(strings.Join(found[:min(2, len(found))], "\n"))
		})
	}
}
