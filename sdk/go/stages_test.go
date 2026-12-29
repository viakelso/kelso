package kelso

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestFileNameHeader(t *testing.T) {
	for name, want := range map[string]string{
		"report.txt":   "report.txt",
		"a b (1).pdf":  "a b (1).pdf",
		"отчёт.txt":    "UTF-8''" + url.PathEscape("отчёт.txt"),
		"a\nb":         "UTF-8''a%0Ab",
		"UTF-8''x.txt": "UTF-8''UTF-8%27%27x.txt",
		"tab\there":    "UTF-8''tab%09here",
	} {
		got := FileNameHeader(name)
		if got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
		if rest, ok := strings.CutPrefix(got, "UTF-8''"); ok {
			if back, err := url.PathUnescape(rest); err != nil || back != name {
				t.Errorf("%q: decodes to %q, %v", name, back, err)
			}
		}
	}
}

func TestSpoolCaps(t *testing.T) {
	f, err := spool(strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	b := make([]byte, 5)
	if _, err := f.Read(b); err != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, err)
	}
}
