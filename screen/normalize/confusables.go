package normalize

import (
	"unicode"
	"unicode/utf8"
)

// latinLookalike maps letters of other scripts that render like a Latin letter to that letter (a subset of the
// Unicode TR39 confusables for Cyrillic, Greek and Armenian, the scripts used in look-alike attacks on Latin text).
var latinLookalike = map[rune]rune{
	// Cyrillic
	'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't',
	'у': 'y', 'х': 'x', 'ѕ': 's', 'і': 'i', 'ї': 'i', 'ј': 'j', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ү': 'y',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'Ѕ': 'S', 'І': 'I', 'Ј': 'J', 'Ү': 'Y', 'Ԁ': 'D', 'Ԛ': 'Q', 'Ԝ': 'W',
	// Greek
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'τ': 't', 'υ': 'u', 'ι': 'i', 'κ': 'k', 'χ': 'x', 'ε': 'e',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
	// Armenian
	'օ': 'o', 'ս': 'u', 'ց': 'g', 'հ': 'h', 'ո': 'n', 'ա': 'w',
}

// Lookalike returns the Latin letter r imitates, if any.
func Lookalike(r rune) (rune, bool) {
	l, ok := latinLookalike[r]
	return l, ok
}

// foldMixed folds look-alike letters to Latin inside words that mix Latin letters with look-alikes. Words written
// wholly in one script are left alone, so Russian or Greek text keeps its own keywords.
func foldMixed(m *mapped, f *Flags) *mapped {
	if !hasLookalike(m.b) {
		return m
	}
	out := &mapped{b: make([]byte, 0, len(m.b)), lo: make([]int32, 0, len(m.b)), hi: make([]int32, 0, len(m.b))}
	b := m.b
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if !wordRune(r) {
			out.copyRange(m, i, i+size)
			i += size
			continue
		}
		j := i
		latin, look := false, false
		for j < len(b) {
			r, s := utf8.DecodeRune(b[j:])
			if !wordRune(r) {
				break
			}
			if r < 0x80 && unicode.IsLetter(r) {
				latin = true
			} else if _, ok := latinLookalike[r]; ok {
				look = true
			}
			j += s
		}
		if !latin || !look {
			out.copyRange(m, i, j)
			i = j
			continue
		}
		f.MixedScript++
		for k := i; k < j; {
			r, s := utf8.DecodeRune(b[k:])
			if l, ok := latinLookalike[r]; ok {
				out.emit([]byte(string(l)), m, k, k+s)
			} else {
				out.copyRange(m, k, k+s)
			}
			k += s
		}
		i = j
	}
	return out
}

func wordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

func hasLookalike(b []byte) bool {
	for i := 0; i < len(b); {
		r, s := utf8.DecodeRune(b[i:])
		if _, ok := latinLookalike[r]; ok {
			return true
		}
		i += s
	}
	return false
}
