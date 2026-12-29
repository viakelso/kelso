package kit

import "strings"

// Preview helpers. A write's Preview shows the approver what changes (09 Operation definition); the approval card
// escapes it for display.

// Max sizes LineDiff works on; longer inputs are cut first.
const (
	maxDiffLines     = 400
	maxDiffLineChars = 1000
)

// LineDiff returns a line diff of before and after: unchanged lines start with "  ", removed with "- ", added with
// "+ ". Inputs are cut to 400 lines of 1000 characters; a cut is marked with a final "…" line.
func LineDiff(before, after string) string {
	a, cutA := diffLines(before)
	b, cutB := diffLines(after)
	// Longest common subsequence, O(len(a)·len(b)) with the caps above.
	lcs := make([][]uint16, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]uint16, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			out = append(out, "  "+a[i])
			i++
			j++
		case i < len(a) && (j == len(b) || lcs[i+1][j] >= lcs[i][j+1]):
			out = append(out, "- "+a[i])
			i++
		default:
			out = append(out, "+ "+b[j])
			j++
		}
	}
	if cutA || cutB {
		out = append(out, "…")
	}
	return strings.Join(out, "\n")
}

func diffLines(s string) ([]string, bool) {
	if s == "" {
		return nil, false
	}
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	cut := false
	if len(lines) > maxDiffLines {
		lines, cut = lines[:maxDiffLines], true
	}
	for i, l := range lines {
		if len([]rune(l)) > maxDiffLineChars {
			lines[i], cut = clip(l, maxDiffLineChars), true
		}
	}
	return lines, cut
}

// Change is a Preview of a text that changes from before to after, with the line diff as Text.
func Change(before, after string) Preview {
	return Preview{Before: before, After: after, Text: LineDiff(before, after)}
}
