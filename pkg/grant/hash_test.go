package grant

import (
	"bytes"
	"errors"
	"net/http"
	"testing"

	"pgregory.net/rapid"
)

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://API.GitHub.com/repos/o/r/issues?state=open": "https://api.github.com/repos/o/r/issues?state=open",
		"HTTPS://api.github.com:443/x":                       "https://api.github.com/x",
		"http://h:80/x":                                      "http://h/x",
		"https://h:8443/x":                                   "https://h:8443/x",
		"https://h":                                          "https://h/",
		"https://h/a%2Fb?q=%20x#frag":                        "https://h/a%2Fb?q=%20x",
		"https://h/x?":                                       "https://h/x?",
		"https://[2001:DB8::1]:8443/x":                       "https://[2001:db8::1]:8443/x",
		"https://[2001:db8::1]:443/x":                        "https://[2001:db8::1]/x",
	} {
		got, err := NormalizeURL(in)
		if err != nil || got != want {
			t.Errorf("NormalizeURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"ftp://h/x", "https://user:pw@h/x", "https:///x", "/relative", "mailto:a@b", "https://h:0/x",
		"https://h:65536/x", "https://h:0443/x", "https://bücher.example/x", "https://h/%zz", "http://:", "https://:443/x", "https://[fe80::1%25eth0]/x", "https://h/?\xc3\xa9",
		"https://h/a\x7f", "https://a.com./x",
	} {
		if _, err := NormalizeURL(in); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("NormalizeURL(%q) accepted", in)
		}
	}
}

func TestRequestHash(t *testing.T) {
	h1, err := RequestHash("POST", "https://api.github.com/repos/o/r/issues/1/comments",
		http.Header{"Content-Type": {"application/json"}, "Accept": {"b", "a"}}, []byte(`{"body":"hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	// Header map order and value order are irrelevant; names are case-insensitive.
	h2, _ := RequestHash("POST", "https://API.github.com:443/repos/o/r/issues/1/comments#x",
		http.Header{"accept": {"a", "b"}, "content-type": {"application/json"}}, []byte(`{"body":"hi"}`))
	if !bytes.Equal(h1, h2) {
		t.Fatal("equivalent requests hash differently")
	}
	for name, h := range map[string]func() ([]byte, error){
		"method": func() ([]byte, error) {
			return RequestHash("PUT", "https://api.github.com/repos/o/r/issues/1/comments", http.Header{"Content-Type": {"application/json"}, "Accept": {"a", "b"}}, []byte(`{"body":"hi"}`))
		},
		"path": func() ([]byte, error) {
			return RequestHash("POST", "https://api.github.com/repos/o/r/issues/2/comments", http.Header{"Content-Type": {"application/json"}, "Accept": {"a", "b"}}, []byte(`{"body":"hi"}`))
		},
		"header value": func() ([]byte, error) {
			return RequestHash("POST", "https://api.github.com/repos/o/r/issues/1/comments", http.Header{"Content-Type": {"text/plain"}, "Accept": {"a", "b"}}, []byte(`{"body":"hi"}`))
		},
		"body": func() ([]byte, error) {
			return RequestHash("POST", "https://api.github.com/repos/o/r/issues/1/comments", http.Header{"Content-Type": {"application/json"}, "Accept": {"a", "b"}}, []byte(`{"body":"ho"}`))
		},
		"escaping": func() ([]byte, error) {
			return RequestHash("POST", "https://api.github.com/repos/o/r/issues/1/comment%73", http.Header{"Content-Type": {"application/json"}, "Accept": {"a", "b"}}, []byte(`{"body":"hi"}`))
		},
	} {
		got, err := h()
		if err != nil || bytes.Equal(got, h1) {
			t.Errorf("%s does not change the hash (%v)", name, err)
		}
	}
}

func TestRequestHashRefusals(t *testing.T) {
	for _, name := range []string{"Authorization", "cookie", "Proxy-Authorization", "proxy-x", "Connection",
		"Keep-Alive", "TE", "Trailer", "Transfer-Encoding", "Upgrade", "Host"} {
		_, err := RequestHash("GET", "https://h/", http.Header{name: {"v"}}, nil)
		if !errors.Is(err, ErrForbiddenHeader) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		method string
		h      http.Header
	}{
		"lower method":  {"get", nil},
		"empty method":  {"", nil},
		"method space":  {"GE T", nil},
		"crlf value":    {"GET", http.Header{"X": {"a\r\nb"}}},
		"nul value":     {"GET", http.Header{"X": {"a\x00"}}},
		"bad name":      {"GET", http.Header{"X Y": {"a"}}},
		"empty name":    {"GET", http.Header{"": {"a"}}},
		"colon in name": {"GET", http.Header{"X:Y": {"a"}}},
	} {
		if _, err := RequestHash(c.method, "https://h/", c.h, nil); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRequestHashProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		body := rapid.SliceOfN(rapid.Byte(), 0, 64).Draw(t, "body")
		other := rapid.SliceOfN(rapid.Byte(), 0, 64).Draw(t, "other")
		a, err := RequestHash("POST", "https://h/x", nil, body)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := RequestHash("POST", "https://h/x", nil, other)
		if bytes.Equal(body, other) != bytes.Equal(a, b) {
			t.Fatal("body hash equality differs from body equality")
		}
	})
}

func TestDescriptorHash(t *testing.T) {
	a, err := DescriptorHash("wsp_01", "con_1", "github.issue.get@1", []byte(`{"repo":"o/r","number":1}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DescriptorHash("wsp_01", "con_1", "github.issue.get@1", []byte(` { "number" : 1.0, "repo":"o/r" } `))
	if !bytes.Equal(a, b) {
		t.Fatal("equivalent JSON inputs hash differently")
	}
	for name, args := range map[string][4]string{
		"workspace":  {"wsp_02", "con_1", "github.issue.get@1", `{"repo":"o/r","number":1}`},
		"connection": {"wsp_01", "con_2", "github.issue.get@1", `{"repo":"o/r","number":1}`},
		"op version": {"wsp_01", "con_1", "github.issue.get@2", `{"repo":"o/r","number":1}`},
		"input":      {"wsp_01", "con_1", "github.issue.get@1", `{"repo":"o/r","number":2}`},
	} {
		h, err := DescriptorHash(args[0], args[1], args[2], []byte(args[3]))
		if err != nil || bytes.Equal(h, a) {
			t.Errorf("%s does not change dh (%v)", name, err)
		}
	}
	for name, in := range map[string]string{
		"dup key":   `{"n":1,"n":2}`,
		"big int":   `{"n":9007199254740993}`,
		"not json":  `{`,
		"two items": `{} {}`,
	} {
		if _, err := DescriptorHash("wsp_01", "con_1", "x@1", []byte(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := DescriptorHash("wsp_01", "con_1", "no-version", []byte(`{}`)); err == nil {
		t.Error("op without version accepted")
	}
}

func TestChainHash(t *testing.T) {
	a, _ := ChainHash("usr_1", "agt_1")
	b, _ := ChainHash("usr_1", "agt_1", "agt_2")
	c, _ := ChainHash("agt_1", "usr_1")
	if bytes.Equal(a, b) || bytes.Equal(a, c) || len(a) != 32 {
		t.Fatal("chain hash does not bind the ids and their order")
	}
	if _, err := ChainHash(); err == nil {
		t.Error("empty chain accepted")
	}
	if _, err := ChainHash("usr_1", ""); err == nil {
		t.Error("empty id accepted")
	}
}

func FuzzNormalizeURL(f *testing.F) {
	for _, s := range []string{"https://h/x?y#z", "https://[::1]:8443/%2e%2e/", "http://a:80", "https://u@h/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := NormalizeURL(s)
		if err != nil {
			return
		}
		// Normalisation is idempotent.
		again, err := NormalizeURL(n)
		if err != nil || again != n {
			t.Fatalf("not idempotent: %q -> %q -> %q (%v)", s, n, again, err)
		}
	})
}
