package longread_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/kit/longread"
)

var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// ctx is a Ctx whose requests all go to answer.
type ctx struct {
	context.Context
	conformance.TestSealer
	answer  func(n int) (*kit.Response, error)
	sent    int
	startBy time.Time
	readEnd time.Time
}

func (c *ctx) Request(method, path string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, path, opts...)
}
func (c *ctx) Do(*kit.Request, any) error { return errors.New("not used") }
func (c *ctx) DoRaw(*kit.Request) (*kit.Response, error) {
	c.sent++
	if c.answer != nil {
		return c.answer(c.sent)
	}
	return &kit.Response{Status: http.StatusOK}, nil
}
func (c *ctx) Connection() kit.Connection { return kit.Connection{ID: "con_x"} }
func (c *ctx) ReadEnd() time.Time         { return c.readEnd }
func (c *ctx) Now() time.Time             { return now }
func (c *ctx) StartBy(t time.Time)        { c.startBy = t }

type turn = longread.Turn[int]

func reader(step func(*turn) error) longread.Reader[int] {
	return longread.Reader[int]{Op: "demo.read", Place: longread.Place{Type: "demo", ID: "a"},
		Begin: func(longread.Window) (int, error) { return 0, nil }, Step: step}
}

func ask(t *turn) error { return t.Do(t.Request("GET", "/x"), nil) }

func since(kv ...string) longread.Input {
	in := longread.Input{Since: "2026-02-01T00:00:00Z"}
	for _, c := range kv {
		in.Cursor = c
	}
	return in
}

func code(err error) problem.Code {
	var ce *kit.CallError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// A fixed end is shown before approval, survives a page boundary and caps a reader that asks to finish at the moving horizon.
func TestFixedEnd(t *testing.T) {
	c := &ctx{Context: t.Context()}
	in := since()
	in.Limit = 1
	r := reader(func(t *turn) error {
		if err := ask(t); err != nil {
			return err
		}
		if t.State() == 1 {
			t.End(t.Horizon())
			return nil
		}
		return t.Give(longread.Item{Type: "demo", ID: "one", Kind: "message", At: t.Window().Since}, 1, "")
	})
	r.End = &longread.EndInput{Until: "2026-02-20T12:00:00Z"}
	want, _ := time.Parse(time.RFC3339, r.End.Until)
	p, err := longread.Preview(c, in, r)
	if err != nil || p.Names["until"] != r.End.Until || c.sent != 0 {
		t.Fatalf("preview: %+v, %v, sent %d", p, err, c.sent)
	}
	out, err := longread.Read(c, in, r)
	if err != nil || out.Next == "" || !out.Window().Until.Equal(want) {
		t.Fatalf("first page: %+v, %v", out, err)
	}
	in.Cursor = out.Next
	r.End.Until = "2026-02-25T00:00:00Z"
	out, err = longread.Read(c, in, r)
	if err != nil || out.Next != "" || out.Resume == "" || !out.CoveredUntil.Equal(want) || !out.Window().Until.Equal(want) {
		t.Fatalf("last page moved its end: %+v, %v", out, err)
	}
	encoded, err := json.Marshal(out)
	if err != nil || strings.Contains(string(encoded), "window") {
		t.Fatalf("internal bounds became output fields: %s, %v", encoded, err)
	}
}

// A reader opts in explicitly; an invalid end is refused and an end in the future stops at the read's initial tolerance.
func TestFixedEndBounds(t *testing.T) {
	for _, until := range []string{"not a time", "2026-01-01T00:00:00Z"} {
		r := reader(func(t *turn) error { t.End(t.Horizon()); return nil })
		r.End = &longread.EndInput{Until: until}
		if _, err := longread.Read(&ctx{Context: t.Context()}, since(), r); code(err) != problem.InvalidInput {
			t.Errorf("%q: %v", until, err)
		}
	}
	r := reader(func(t *turn) error { t.End(t.Horizon()); return nil })
	r.End = &longread.EndInput{Until: "2027-01-01T00:00:00Z"}
	out, err := longread.Read(&ctx{Context: t.Context()}, since(), r)
	if err != nil || !out.CoveredUntil.Equal(now.Add(-longread.Tolerance)) {
		t.Fatalf("future end: %+v, %v", out, err)
	}
}

// Looking through old entries may give nothing for a whole page. It ends after its requests with a next that goes on.
func TestEmptyPagesMoveOn(t *testing.T) {
	step := func(t *turn) error {
		if t.State() == 45 {
			t.End(t.Window().Until)
			return nil
		}
		if err := ask(t); err != nil {
			return err
		}
		t.Move(t.State()+1, "")
		return nil
	}
	c, in := &ctx{Context: t.Context()}, since()
	for i, want := range []int{20, 20, 5} {
		c.sent = 0
		out, err := longread.Read(c, in, reader(step))
		if err != nil || c.sent != want || len(out.Items) != 0 || (out.Next == "") != (i == 2) {
			t.Fatalf("page %d: %d requests, want %d: %+v %v", i+1, c.sent, want, out, err)
		}
		if out.NotCovered == nil {
			t.Fatalf("page %d has no not_covered", i+1)
		}
		in.Cursor = out.Next
	}
}

// No request starts later than ten seconds after the page began; a page that got nowhere by then is an error, since its
// next would lead to the same place.
func TestStartWindow(t *testing.T) {
	for _, moves := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			c := &ctx{Context: t.Context(), answer: func(int) (*kit.Response, error) {
				time.Sleep(4 * time.Second)
				return &kit.Response{Status: http.StatusOK}, nil
			}}
			began := time.Now()
			out, err := longread.Read(c, since(), reader(func(t *turn) error {
				for {
					if err := ask(t); err != nil {
						return err
					}
					if moves {
						t.Move(t.State()+1, "")
					}
				}
			}))
			if c.sent != 3 || !c.startBy.Equal(began.Add(longread.StartWindow)) {
				t.Fatalf("%d requests of 4 s started, want 3; the runtime was told %s", c.sent, c.startBy.Sub(began))
			}
			var se *kit.Error
			if moves && (err != nil || out.Next == "") || !moves && (!errors.As(err, &se) || se.Class != kit.ErrTransient) {
				t.Fatalf("moves %v: %+v %v", moves, out, err)
			}
		})
	}
}

// A step that can't move on is a bug of the connector, never a next that leads nowhere.
func TestNoProgressIsAnError(t *testing.T) {
	for name, step := range map[string]func(*turn) error{
		"does nothing": func(*turn) error { return nil },
		"needs more than a page": func(t *turn) error {
			for {
				if err := ask(t); err != nil {
					return err
				}
			}
		},
	} {
		if _, err := longread.Read(&ctx{Context: t.Context()}, since(), reader(step)); code(err) != problem.Internal {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The connection's own budget: a page with something on it ends, one without is refused with the runtime's error.
func TestEmptyBudget(t *testing.T) {
	for _, room := range []int{0, 3} {
		c := &ctx{Context: t.Context(), answer: func(n int) (*kit.Response, error) {
			if n > room {
				return nil, kit.ErrRateBudget
			}
			return &kit.Response{Status: http.StatusOK}, nil
		}}
		out, err := longread.Read(c, since(), reader(func(t *turn) error {
			if err := ask(t); err != nil {
				return err
			}
			return t.Give(longread.Item{Type: "x", ID: "1", Kind: "message", At: now}, t.State()+1, "")
		}))
		if room == 0 && !errors.Is(err, kit.ErrRateBudget) || room > 0 && (err != nil || len(out.Items) != room || out.Next == "") {
			t.Errorf("room for %d: %+v %v", room, out, err)
		}
	}
}

// A step may go on changing the position it passed with an item, or the one State returned: the page ends behind the last
// item given, and the next one begins with the item that had no room.
func TestPositionIsKeptAsGiven(t *testing.T) {
	type place struct {
		N    int
		Seen map[string]bool
	}
	r := longread.Reader[*place]{Op: "demo.read",
		Begin: func(longread.Window) (*place, error) { return &place{Seen: map[string]bool{}}, nil },
		Step: func(t *longread.Turn[*place]) error {
			p, ids := t.State(), []string{""}
			for p.N < 5 {
				p.N++
				id := strconv.Itoa(p.N)
				p.Seen[id], ids[0] = true, id
				t.Sign(longread.Gap{What: longread.GapReviews, IDs: ids})
				if err := t.Give(longread.Item{Type: "x", ID: id, Kind: "message", At: now}, p, ""); err != nil {
					return err
				}
			}
			t.State().N = 9
			if n := t.State().N; n != 5 {
				return errors.New("the stored position is " + strconv.Itoa(n))
			}
			t.End(now)
			return nil
		}}
	for limit := 1; limit <= 6; limit++ {
		var got, signed []string
		in := since()
		in.Limit = limit
		for range 10 {
			out, err := longread.Read(&ctx{Context: t.Context()}, in, r)
			if err != nil {
				t.Fatalf("limit %d: %v", limit, err)
			}
			for _, it := range out.Items {
				got = append(got, it.ID)
			}
			if in.Cursor = out.Next; out.Next == "" {
				signed = out.NotCovered[0].IDs
				break
			}
		}
		if want := []string{"1", "2", "3", "4", "5"}; !slices.Equal(got, want) || !slices.Equal(signed, want) {
			t.Errorf("limit %d: got items %v and signs %v, want %v", limit, got, signed, want)
		}
	}
}

// A position that can't be written as JSON fails the page, by whatever method it was stored.
func TestPositionNotJSON(t *testing.T) {
	for name, store := range map[string]func(*longread.Turn[float64]) error{
		"give": func(t *longread.Turn[float64]) error {
			return t.Give(longread.Item{Type: "x", ID: "1", Kind: "message", At: now}, math.Inf(1), "")
		},
		"move, then end": func(t *longread.Turn[float64]) error { t.Move(math.Inf(1), ""); t.End(now); return nil },
	} {
		out, err := longread.Read(&ctx{Context: t.Context()}, since(), longread.Reader[float64]{Op: "demo.read",
			Begin: func(longread.Window) (float64, error) { return 0, nil }, Step: store})
		var bad *json.UnsupportedValueError
		if !errors.As(err, &bad) {
			t.Errorf("%s: %+v %v", name, out, err)
		}
	}
}

// Signs and reasons met on the first page are on the last one. A sign of a step that didn't store its position isn't on
// this page: the next page meets it again.
func TestSignsReachTheLastPage(t *testing.T) {
	step := func(t *turn) error {
		switch t.State() {
		case 0:
			t.Sign(longread.Gap{What: longread.GapReviews, IDs: []string{"p1"}})
			t.Sign(longread.Gap{What: longread.GapSameSecond, Time: now})
			t.Short(kit.IncompleteServiceCap)
			return t.Give(longread.Item{Type: "x", ID: "no time", Kind: "message"}, 1, "")
		case 1:
			t.Sign(longread.Gap{What: "not stored"})
			for {
				if err := ask(t); err != nil {
					return err
				}
				if t.State() == 1 && t.Window().Option == "" {
					t.Move(2, "")
				}
			}
		}
		t.Sign(longread.Gap{What: longread.GapReviews, IDs: []string{"p2", "p1"}})
		t.Sign(longread.Gap{What: longread.GapSameSecond, Time: now.Add(-time.Hour)})
		t.End(now)
		return nil
	}
	r := reader(step)
	first, err := longread.Read(&ctx{Context: t.Context()}, since(), r)
	if err != nil || first.Omitted != 1 || first.Next == "" {
		t.Fatalf("%+v %v", first, err)
	}
	last, err := longread.Read(&ctx{Context: t.Context()}, since(first.Next), r)
	if err != nil || last.Next != "" || last.Complete || last.Omitted != 0 ||
		!slices.Equal(last.Incomplete, []string{kit.IncompleteWithheld, kit.IncompleteServiceCap}) {
		t.Fatalf("%+v %v", last, err)
	}
	got, _ := json.Marshal(last.NotCovered)
	if want := `[{"what":"reviews","ids":["p1","p2"]},{"what":"same_second","time":"2026-03-01T11:00:00Z"},{"what":"not stored"}]`; string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// At most 20 items are listed, and none once the sign is about more or about any: the list would read as all of them.
func TestManyIDs(t *testing.T) {
	for name, signs := range map[string][]longread.Gap{
		"too many": func() (out []longread.Gap) {
			for i := range longread.MaxGapIDs + 5 {
				out = append(out, longread.Gap{What: "reviews", IDs: []string{strconv.Itoa(i)}})
			}
			return out
		}(),
		"any": {{What: "reviews", IDs: []string{"1"}}, {What: "reviews"}, {What: "reviews", IDs: []string{"2"}}},
	} {
		out, err := longread.Read(&ctx{Context: t.Context()}, since(), reader(func(t *turn) error {
			for _, g := range signs {
				t.Sign(g)
			}
			t.End(now)
			return nil
		}))
		if err != nil || len(out.NotCovered) != 1 || len(out.NotCovered[0].IDs) != 0 {
			t.Errorf("%s: %+v %v", name, out.NotCovered, err)
		}
	}
}

// covered_until stays two minutes behind the clock whatever the connector says, and never before since: resume would
// otherwise skip what the service shows late, or go back.
func TestCoveredUntilAndResume(t *testing.T) {
	r := reader(func(t *turn) error { t.End(now.Add(time.Hour)); return nil })
	r.Option = "from january"
	in := since()
	for _, c := range []struct{ since, want time.Time }{
		{now.Add(-time.Hour), now.Add(-longread.Tolerance)}, {now.Add(-time.Minute), now.Add(-time.Minute)},
	} {
		in.Since = c.since.Format(time.RFC3339)
		if out, err := longread.Read(&ctx{Context: t.Context()}, in, r); err != nil || !out.CoveredUntil.Equal(c.want) || !out.Complete {
			t.Fatalf("since %s: %+v %v", c.since, out, err)
		}
	}
	first, err := longread.Read(&ctx{Context: t.Context()}, in, r)
	if err != nil {
		t.Fatal(err)
	}
	on := longread.Input{Resume: first.Resume}
	if _, err := longread.Read(&ctx{Context: t.Context()}, on, r); code(err) != problem.InvalidInput {
		t.Errorf("an option beside resume: %v", err)
	}
	var got longread.Window
	r.Option = ""
	r.Begin = func(w longread.Window) (int, error) { got = w; return 0, nil }
	if _, err := longread.Read(&ctx{Context: t.Context()}, on, r); err != nil || got.Option != "from january" || !got.Since.Equal(first.CoveredUntil) {
		t.Errorf("resume: %+v %v", got, err)
	}
	other := r
	other.Op = "demo.other"
	if _, err := longread.Read(&ctx{Context: t.Context()}, on, other); code(err) != problem.CursorInvalid {
		t.Errorf("the resume of another op: %v", err)
	}
}

// A position that doesn't fit a cursor is an error at once, not a next that fails.
func TestPositionTooLong(t *testing.T) {
	_, err := longread.Read(&ctx{Context: t.Context()}, since(), longread.Reader[string]{Op: "demo.read",
		Begin: func(longread.Window) (string, error) { return "", nil },
		Step: func(t *longread.Turn[string]) error {
			if err := t.Do(t.Request("GET", "/x"), nil); err != nil {
				return err
			}
			t.Move(t.State()+strings.Repeat("x", 200), "")
			return nil
		}})
	if code(err) != problem.Internal {
		t.Fatal(err)
	}
}

// The approver of a read sees the place and how far back it goes, also when it goes on from a resume, on any page.
func TestPreview(t *testing.T) {
	c := &ctx{Context: t.Context()}
	r := reader(func(t *turn) error { t.End(t.Window().Until); return nil })
	r.Option, r.OptionName = "2025-12-01", "threads_from"
	out, err := longread.Read(c, since(), r)
	if err != nil {
		t.Fatal(err)
	}
	resumed := r
	resumed.Option = ""
	for name, tc := range map[string]struct {
		in    longread.Input
		r     longread.Reader[int]
		since string
	}{
		"since":        {since(), r, "2026-02-01T00:00:00Z"},
		"a later page": {since("kc1.x"), r, "2026-02-01T00:00:00Z"},
		"resume":       {longread.Input{Resume: out.Resume}, resumed, out.CoveredUntil.Format(time.RFC3339)},
	} {
		p, err := longread.Preview(c, tc.in, tc.r)
		if err != nil || p.Names["place"] != "demo a" || p.Names["since"] != tc.since || p.Names["threads_from"] != "2025-12-01" ||
			!strings.Contains(p.Text, tc.since) || !strings.Contains(p.Text, "2025-12-01") {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
	if _, err := longread.Preview(c, longread.Input{Resume: "x"}, resumed); code(err) != problem.CursorInvalid {
		t.Errorf("a wrong resume: %v", err)
	}
	if c.sent != 0 {
		t.Errorf("%d requests", c.sent)
	}
}

// A delayed execution cannot widen the fixed end its approver saw, including an omitted or future until.
func TestFixedEndKeepsApprovalBound(t *testing.T) {
	for _, supplied := range []string{"", "2027-01-01T00:00:00Z"} {
		c := &ctx{Context: t.Context(), readEnd: now.Add(-time.Hour)}
		r := reader(func(t *turn) error { t.End(t.Horizon()); return nil })
		r.End = &longread.EndInput{Until: supplied}
		out, err := longread.Read(c, since(), r)
		if err != nil || !out.CoveredUntil.Equal(c.readEnd) {
			t.Fatalf("%q: %+v %v", supplied, out, err)
		}
	}
}
