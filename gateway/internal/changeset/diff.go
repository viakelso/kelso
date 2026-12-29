package changeset

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
)

// Line is one line of a line diff: Op is " " (both), "-" (only before) or "+" (only after).
type Line struct {
	Op   string `json:"op"`
	Text string `json:"text"`
}

// LineDiff is an edit script from before to after, line by line: the policy item's diff on the review page, computed
// by the gateway from the active document and the proposed one. It is Myers' O(ND) algorithm with its linear-space
// refinement (the middle snake, bisected), so memory stays O(N+M) whatever the documents' size and how far apart they
// are. A line found on one side only can't be common to both, so it is marked before the search, which then runs over
// the lines the two sides share.
//
// The script is a shortest one unless a bisection grows too expensive: as GNU diff's too_expensive heuristic, once its
// search passes Bound(N+M) steps it splits at the point that reached furthest instead of the true middle, so time
// stays near O((N+M)^1.5). Such a script still rebuilds both sides and marks every changed line; it may only show
// some unchanged lines as removed and added again. It depends on the input alone, so the same documents always give
// the same script. The search checks ctx every few thousand steps and stops with its error once it is done.
func LineDiff(ctx context.Context, before, after string) ([]Line, error) {
	a, b := splitLines(before), splitLines(after)
	// Lines as numbers, so the search compares ints.
	ids := map[string]int{}
	num := func(ls []string) []int {
		out := make([]int, len(ls))
		for i, l := range ls {
			id, ok := ids[l]
			if !ok {
				id = len(ids)
				ids[l] = id
			}
			out[i] = id
		}
		return out
	}
	an, bn := num(a), num(b)
	inA, inB := make([]bool, len(ids)), make([]bool, len(ids))
	for _, id := range an {
		inA[id] = true
	}
	for _, id := range bn {
		inB[id] = true
	}
	// del[i]: a[i] is removed; ins[j]: b[j] is added. A line only one side has is one of them already.
	del, ins := make([]bool, len(a)), make([]bool, len(b))
	var ka, kb []int // the indices of the lines both sides have, in order
	for i, id := range an {
		if inB[id] {
			ka = append(ka, i)
		} else {
			del[i] = true
		}
	}
	for j, id := range bn {
		if inA[id] {
			kb = append(kb, j)
		} else {
			ins[j] = true
		}
	}
	av, bv := make([]int, len(ka)), make([]int, len(kb))
	for i, k := range ka {
		av[i] = an[k]
	}
	for j, k := range kb {
		bv[j] = bn[k]
	}
	d := differ{ctx: ctx, av: av, bv: bv, ka: ka, kb: kb, del: del, ins: ins, bound: Bound(len(ka) + len(kb))}
	d.diff(0, len(ka), 0, len(kb))
	if d.err != nil {
		return nil, d.err
	}
	out := make([]Line, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && del[i]:
			out = append(out, Line{"-", a[i]})
			i++
		case j < len(b) && ins[j]:
			out = append(out, Line{"+", b[j]})
			j++
		default:
			out = append(out, Line{" ", a[i]})
			i++
			j++
		}
	}
	return out, nil
}

// Bound is how many steps one bisection of a diff over n lines searches for the true middle before it settles for
// the point that reached furthest: about the square root of n, never under 4096 (GNU diff's too_expensive).
func Bound(n int) int {
	b := 1
	for n > 0 {
		n >>= 2
		b <<= 1
	}
	return max(b, 4096)
}

// checkEvery is how many diagonal steps the search takes between two checks of its context.
const checkEvery = 4096

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// differ marks the removed and added lines of the subsequences ka (of a) and kb (of b).
type differ struct {
	ctx      context.Context
	err      error // the context's, once it ended; the search then stops
	av, bv   []int // the ids of the lines both sides have, in order
	ka, kb   []int // their indices in a and b
	del, ins []bool
	bound    int // the steps of a bisection before it takes the furthest point (Bound)
	work     int // diagonal steps since the context was last checked
}

// tick counts n diagonal steps and checks the context every checkEvery of them.
func (d *differ) tick(n int) bool {
	if d.work += n; d.work >= checkEvery {
		d.work = 0
		if err := d.ctx.Err(); err != nil {
			d.err = err
		}
	}
	return d.err == nil
}

// diff marks the edit script of ka[aLo:aHi] to kb[bLo:bHi].
func (d *differ) diff(aLo, aHi, bLo, bHi int) {
	if d.err != nil {
		return
	}
	av, bv := d.av, d.bv
	for aLo < aHi && bLo < bHi && av[aLo] == bv[bLo] {
		aLo, bLo = aLo+1, bLo+1
	}
	for aLo < aHi && bLo < bHi && av[aHi-1] == bv[bHi-1] {
		aHi, bHi = aHi-1, bHi-1
	}
	switch {
	case aLo == aHi:
		for j := bLo; j < bHi; j++ {
			d.ins[d.kb[j]] = true
		}
		return
	case bLo == bHi:
		for i := aLo; i < aHi; i++ {
			d.del[d.ka[i]] = true
		}
		return
	}
	x, y, ok := d.bisect(aLo, aHi, bLo, bHi)
	if d.err != nil {
		return
	}
	if !ok || (x == aLo && y == bLo) || (x == aHi && y == bHi) { // nothing in common, or no point that splits it
		for i := aLo; i < aHi; i++ {
			d.del[d.ka[i]] = true
		}
		for j := bLo; j < bHi; j++ {
			d.ins[d.kb[j]] = true
		}
		return
	}
	d.diff(aLo, x, bLo, y)
	d.diff(x, aHi, y, bHi)
}

// bisect finds where a shortest edit path of ka[aLo:aHi] to kb[bLo:bHi] crosses its middle (the middle snake),
// searching forward from the start and backward from the end at once, in O(N+M) memory. The common prefix and
// suffix are trimmed, so the point splits the problem into two smaller ones. Past d.bound steps it returns the
// point either search reached furthest (the most lines from its end), forward first on a tie and the lowest
// diagonal among equals, so the split is deterministic.
func (d *differ) bisect(aLo, aHi, bLo, bHi int) (int, int, bool) {
	n, m := aHi-aLo, bHi-bLo
	maxD := (n + m + 1) / 2
	lim := min(maxD, d.bound) // the steps this bisection may take: its arrays need no more diagonals
	off, size := lim, 2*lim+2
	v1, v2 := make([]int, size), make([]int, size)
	for i := range v1 {
		v1[i], v2[i] = -1, -1
	}
	v1[off+1], v2[off+1] = 0, 0
	delta := n - m
	front := delta%2 != 0 // with an odd delta the forward search finds the overlap, else the backward one
	k1start, k1end, k2start, k2end := 0, 0, 0, 0
	av, bv := d.av[aLo:aHi], d.bv[bLo:bHi]
	for step := 0; step < lim; step++ {
		if !d.tick(2*step + 2) {
			return 0, 0, false
		}
		for k1 := -step + k1start; k1 <= step-k1end; k1 += 2 {
			i := off + k1
			var x1 int
			if k1 == -step || (k1 != step && v1[i-1] < v1[i+1]) {
				x1 = v1[i+1]
			} else {
				x1 = v1[i-1] + 1
			}
			y1 := x1 - k1
			for x1 < n && y1 < m && av[x1] == bv[y1] {
				x1, y1 = x1+1, y1+1
			}
			v1[i] = x1
			switch {
			case x1 > n:
				k1end += 2 // off the right of the grid
			case y1 > m:
				k1start += 2 // off the bottom
			case front:
				if j := off + delta - k1; j >= 0 && j < size && v2[j] != -1 && x1 >= n-v2[j] {
					return aLo + x1, bLo + y1, true
				}
			}
		}
		for k2 := -step + k2start; k2 <= step-k2end; k2 += 2 {
			i := off + k2
			var x2 int
			if k2 == -step || (k2 != step && v2[i-1] < v2[i+1]) {
				x2 = v2[i+1]
			} else {
				x2 = v2[i-1] + 1
			}
			y2 := x2 - k2
			for x2 < n && y2 < m && av[n-1-x2] == bv[m-1-y2] {
				x2, y2 = x2+1, y2+1
			}
			v2[i] = x2
			switch {
			case x2 > n:
				k2end += 2
			case y2 > m:
				k2start += 2
			case !front:
				if j := off + delta - k2; j >= 0 && j < size && v1[j] != -1 {
					x1 := v1[j]
					y1 := off + x1 - j
					if x1 >= n-x2 {
						return aLo + x1, bLo + y1, true
					}
				}
			}
		}
		if step+1 >= d.bound {
			return d.furthest(v1, v2, off, step, n, m, aLo, bLo)
		}
	}
	return 0, 0, false
}

// furthest is the point a bisection that grew too expensive splits at: of the diagonals each search has reached
// after step steps, the point on the grid with the most lines behind it (x+y from the start, or from the end for the
// backward search), forward first on a tie and the lowest diagonal among equals.
func (d *differ) furthest(v1, v2 []int, off, step, n, m, aLo, bLo int) (int, int, bool) {
	bx, by, best := 0, 0, -1
	for k := -step; k <= step; k += 2 {
		x := v1[off+k]
		if y := x - k; x >= 0 && x <= n && y >= 0 && y <= m && x+y > best {
			bx, by, best = x, y, x+y
		}
	}
	for k := -step; k <= step; k += 2 {
		x := v2[off+k]
		if y := x - k; x >= 0 && x <= n && y >= 0 && y <= m && x+y > best {
			bx, by, best = n-x, m-y, x+y
		}
	}
	if best <= 0 {
		return 0, 0, false
	}
	return aLo + bx, bLo + by, true
}

// PolicyText is a policy document as a change set's diff shows it and the touch signs it: its JSON with object keys
// sorted and numbers kept as written (so a document read back from the database and one encoded from a parsed draft
// come out the same), pretty-printed with one field per line and a line's trailing comma left out (so a field added
// at the end of an object doesn't show the one before it as changed too). Invisible format characters (bidi
// controls such as U+202E, zero-width ones) are written as JSON escapes, so a line can't look like another on the
// review page or in the passkey dialog. No document is no text.
func PolicyText(doc json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(doc)) == 0 {
		return "", nil
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("policy document: %w", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", fmt.Errorf("policy document: %w", err)
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	for i, l := range lines {
		lines[i] = escapeFormat(strings.TrimSuffix(l, ","))
	}
	return strings.Join(lines, "\n"), nil
}

// escapeFormat writes each invisible format character (Unicode category Cf) of a JSON line as its \u escape. The
// encoder already escapes control characters and U+2028/U+2029; a backslash in a value is written \\, so an escape
// here can't be mistaken for text.
func escapeFormat(s string) string {
	if strings.IndexFunc(s, isFormat) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if !isFormat(r) {
			b.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
	}
	return b.String()
}

func isFormat(r rune) bool { return unicode.Is(unicode.Cf, r) }
