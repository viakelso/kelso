package screen_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"unicode"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/normalize"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const displayVectorFile = "../api/testvectors/display.json"

type displayVector struct {
	Name               string `json:"name"`
	Input              string `json:"input"` // hex: inputs include invalid UTF-8
	Display            string `json:"display"`
	DisplayHidden      int    `json:"display_hidden"`
	DisplayConfusables int    `json:"display_confusables"`
	Line               string `json:"line"`
	LineHidden         int    `json:"line_hidden"`
	LineConfusables    int    `json:"line_confusables"`
}

type displayFile struct {
	Description string          `json:"description"`
	Lookalikes  []string        `json:"lookalikes"` // code points (hex, at least 4 digits) normalize.Lookalike maps to Latin
	Vectors     []displayVector `json:"vectors"`
}

// displayPool holds the runes and byte strings the generated inputs mix: ASCII, the backslash, each class of
// hidden character, line breaks, look-alikes, fullwidth forms, marks, digits of other scripts, characters of other
// scripts that are not look-alikes, emoji, and invalid UTF-8 (a lone continuation byte, an overlong form, an
// encoded surrogate, a truncated sequence). All were assigned long ago, so Unicode versions agree on them.
var displayPool = []string{
	"a", "p", "y", "l", "Z", "0", "7", " ", "/", ".", ":", "-", "\\", "{", "}", "u",
	"\n", "\t", "\r", "\x1b", "\x7f", "\u0085", "\u009b", "\u00ad", "\u200b", "\u200d", "\u202e", "\u2066",
	"\u2028", "\u2029", "\ufe0f", "\U000e0041", "\U000e0100", "\u034f", "\u3164", "\u180e", "\ufeff",
	"а", "о", "р", "і", "ж", "Ж", "α", "λ", "Ω", "օ", "ա", "ք",
	"\uff47", "\uff21", "\uff10", "\uff3b", "\uff01", "\uff5e", "\u3000",
	"e\u0301", "\u0301", "\u0663", "\u0967", "é", "ß", "ﬁ", "Ꭺ", "中", "😀", "👍\U0001f3fd",
	"\xff", "\x80", "\xc0\xaf", "\xed\xa0\x80", "\xe2\x82", "\xf4\x90\x80\x80",
}

var displayCases = []struct{ name, in string }{
	{"empty", ""},
	{"latin", "acme/api"},
	{"cyrillic-in-latin", "acme/apі"},
	{"cyrillic-prefix", "раypal.com"},
	{"russian-phrase", "Привет, мир"},
	{"greek-word", "αλφα"},
	{"greek-in-latin", "αdmin"},
	{"armenian-in-latin", "gօօgle"},
	{"fullwidth-letter", "ｇithub"},
	{"fullwidth-word", "\uff47\uff49\uff54\uff48\uff55\uff42"},
	{"fullwidth-in-cyrillic", "мир\uff41"},
	{"fullwidth-digits", "\uff11\uff12\uff13"},
	{"fullwidth-brackets", "\uff3bkelso:removed otp\uff3d"},
	{"ideographic-space", "a\u3000b"},
	{"zero-width-space", "pay\u200bpal"},
	{"rlo", "invoice\u202egpj.exe"},
	{"tag", "x\U000e0041y"},
	{"controls", "a\x1bb\rc\nd\te"},
	{"del-and-c1", "a\x7fb\u009bc\u0085d"},
	{"soft-hyphen", "pay\u00adpal"},
	{"bom", "\ufeffadmin"},
	{"variation-selector", "ok\u2714\ufe0f"},
	{"zwj-emoji", "👨\u200d💻"},
	{"hangul-filler", "a\u3164b"},
	{"combining-mark", "cafe\u0301"},
	{"mark-on-cyrillic-in-latin", "ad\u0430\u0301min"},
	{"arabic-digits", "build-\u0663"},
	{"line-separators", "line\u2028break\u2029para"},
	{"invalid-byte", "bad \xff byte"},
	{"overlong", "\xc0\xaf"},
	{"surrogate", "\xed\xa0\x80x"},
	{"truncated", "x\xe2\x82"},
	{"above-max", "\xf4\x90\x80\x80"},
	{"replacement-char", "\ufffd"},
	{"literal-escape", `literal \u{200B}`},
	{"backslash-path", `path C:\users`},
	{"backslash-before-hidden", "\\\u200b"},
	{"double-backslash-escape", `\\u{200B}`},
	{"imap-flags", `\Flagged \Seen`},
	{"backslash-end", `end\`},
	{"backslash-before-newline", "a\\\nb"},
	{"backslash-before-non-ascii", `\é`},
	{"injective-a", "\\u{000A}"},
	{"injective-b", "\n"},
	{"multi-line", "main\nrepo: acme/api\tx"},
	{"trailing-newline", "x\n"},
}

func seed(label string) [32]byte { return sha256.Sum256([]byte("kelso-testvector\x00" + label)) }

// stream is a deterministic choice sequence for generated vectors: SHA-256(seed || counter), four bytes at a time.
// Randomness proper comes from crypto/rand only; this needs to be reproducible, not unpredictable.
type stream struct {
	seed [32]byte
	n    uint64
}

// intN returns a value in [0, n), with a modulo bias that doesn't matter for picking test inputs.
func (s *stream) intN(n int) int {
	var b [40]byte
	copy(b[:], s.seed[:])
	binary.BigEndian.PutUint64(b[32:], s.n)
	s.n++
	h := sha256.Sum256(b[:])
	return int(binary.BigEndian.Uint32(h[:4]) % uint32(n))
}

func displayVectorOf(name, in string) displayVector {
	d, dr := screen.EscapeForDisplay(in)
	l, lr := screen.EscapeLine(in)
	return displayVector{Name: name, Input: hex.EncodeToString([]byte(in)),
		Display: d, DisplayHidden: dr.Hidden, DisplayConfusables: dr.Confusables,
		Line: l, LineHidden: lr.Hidden, LineConfusables: lr.Confusables}
}

func buildDisplayVectors() displayFile {
	f := displayFile{Description: "Display escaping (screen.EscapeForDisplay for preview bodies, screen.EscapeLine for " +
		"single-line fields such as summaries and bind values): hidden characters and invalid UTF-8 become \\u{…} and " +
		"\\x{…}, look-alike letters in words that mix them with Latin ones and fullwidth ASCII become \\u{…}, and a " +
		"backslash is doubled where it could be read as part of an escape (before a backslash, \"u{\" or \"x{\", or a byte " +
		"outside printable ASCII) and shown as it is elsewhere. Inputs are hex (some are invalid UTF-8); outputs and counts must match exactly. " +
		"lookalikes lists the code points normalize.Lookalike maps to Latin. Generated with Go's Unicode " +
		unicode.Version + " tables; the inputs avoid characters whose properties changed since Unicode 6."}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if _, ok := normalize.Lookalike(r); ok {
			f.Lookalikes = append(f.Lookalikes, fmt.Sprintf("%04X", r))
		}
	}
	for _, c := range displayCases {
		f.Vectors = append(f.Vectors, displayVectorOf(c.name, c.in))
	}
	rng := &stream{seed: seed("display-random")}
	for i := range 96 {
		var b bytes.Buffer
		for range 1 + rng.intN(12) {
			b.WriteString(displayPool[rng.intN(len(displayPool))])
		}
		f.Vectors = append(f.Vectors, displayVectorOf(fmt.Sprintf("random-%02d", i), b.String()))
	}
	return f
}

// TestDisplayVectors pins the display escaping in api/testvectors/display.json, which the web admin and SDK tests
// reproduce: an approver sees the same text in the CLI and the browser, and the browser escapes the signed
// statement's raw values exactly as the gateway escaped the approval it shows.
func TestDisplayVectors(t *testing.T) {
	got, err := json.MarshalIndent(buildDisplayVectors(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *updateVectors {
		if err := os.WriteFile(filepath.Clean(displayVectorFile), got, 0o644); err != nil { //nolint:gosec // shared test data
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(displayVectorFile)
	if err != nil {
		t.Fatalf("read vectors (run go test -update-vectors once): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from what screen computes; the display escaping changed", displayVectorFile)
	}
}
