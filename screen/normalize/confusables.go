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

// The letters of latinLookalike all lie in [lookalikeMin, lookalikeMax]; lookalike is the map as a table over them
// (0: none), since every word of a text in such a script is checked.
const (
	lookalikeMin = 0x0370
	lookalikeMax = 0x058f
)

var lookalike = func() (t [lookalikeMax - lookalikeMin + 1]byte) {
	for r, l := range latinLookalike {
		t[r-lookalikeMin] = byte(l)
	}
	return t
}()

func lookalikeOf(r rune) (byte, bool) {
	if r < lookalikeMin || r > lookalikeMax {
		return 0, false
	}
	l := lookalike[r-lookalikeMin]
	return l, l != 0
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
			} else if _, ok := lookalikeOf(r); ok {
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
			if l, ok := lookalikeOf(r); ok {
				out.emit([]byte{l}, m, k, k+s)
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
		if b[i] < utf8.RuneSelf {
			i++
			continue
		}
		r, s := utf8.DecodeRune(b[i:])
		if _, ok := lookalikeOf(r); ok {
			return true
		}
		i += s
	}
	return false
}
