package verify

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/grant"
)

func gz(t testing.TB, b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zl(t testing.TB, b []byte) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	_, _ = w.Write(b)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecodeBody(t *testing.T) {
	plain := []byte(`{"token":"secret"}`)
	big := bytes.Repeat([]byte("a"), 1<<16)
	cases := []struct {
		name       string
		h          http.Header
		body       []byte
		decompress bool
		want       []byte
		code       string
	}{
		{"none", http.Header{}, plain, false, plain, ""},
		{"identity", http.Header{"Content-Encoding": {"identity"}}, plain, false, plain, ""},
		{"identity twice", http.Header{"Content-Encoding": {"Identity", " identity ,"}}, plain, false, plain, ""},
		{"chunked", http.Header{"Transfer-Encoding": {"chunked"}}, plain, false, plain, ""},
		{"gzip not allowed", http.Header{"Content-Encoding": {"gzip"}}, gz(t, plain), false, nil, grant.RefusalUpstreamError},
		{"gzip hidden on a second line", http.Header{"Content-Encoding": {"identity", "gzip"}}, gz(t, plain), false, nil, grant.RefusalUpstreamError},
		{"gzip in a list", http.Header{"Content-Encoding": {"identity,gzip"}}, gz(t, plain), false, nil, grant.RefusalUpstreamError},
		{"gzip allowed", http.Header{"Content-Encoding": {"GZIP"}}, gz(t, plain), true, plain, ""},
		{"x-gzip allowed", http.Header{"Content-Encoding": {"x-gzip"}}, gz(t, plain), true, plain, ""},
		{"deflate allowed", http.Header{"Content-Encoding": {"deflate"}}, zl(t, plain), true, plain, ""},
		{"stacked", http.Header{"Content-Encoding": {"gzip, gzip"}}, gz(t, gz(t, plain)), true, nil, grant.RefusalUpstreamError},
		{"stacked lines", http.Header{"Content-Encoding": {"gzip", "deflate"}}, zl(t, gz(t, plain)), true, nil, grant.RefusalUpstreamError},
		{"unknown", http.Header{"Content-Encoding": {"br"}}, plain, true, nil, grant.RefusalUpstreamError},
		{"corrupt", http.Header{"Content-Encoding": {"gzip"}}, []byte("\x1f\x8bnope"), true, nil, grant.RefusalUpstreamError},
		{"truncated", http.Header{"Content-Encoding": {"gzip"}}, gz(t, plain)[:10], true, nil, grant.RefusalUpstreamError},
		{"bomb", http.Header{"Content-Encoding": {"gzip"}}, gz(t, big), true, nil, grant.RefusalResponseTooLarge},
		{"transfer gzip", http.Header{"Transfer-Encoding": {"gzip, chunked"}}, gz(t, plain), true, nil, grant.RefusalUpstreamError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, code := decodeBody(tc.h, tc.body, 1<<10, tc.decompress)
			if code != tc.code || !bytes.Equal(got, tc.want) {
				t.Fatalf("got %q %q", got, code)
			}
		})
	}
}

func FuzzDecodeBody(f *testing.F) {
	f.Add("gzip", gz(f, []byte("hello")), true)
	f.Add("deflate", zl(f, []byte("hello")), true)
	f.Add("identity, gzip", []byte("x"), false)
	f.Fuzz(func(t *testing.T, enc string, body []byte, decompress bool) {
		h := http.Header{}
		for line := range strings.SplitSeq(enc, "\n") {
			h.Add("Content-Encoding", line)
		}
		out, code := decodeBody(h, body, 1<<12, decompress)
		if code == "" && len(out) > 1<<12 {
			t.Fatal("decoded body over the cap")
		}
		if code == "" && len(codings(h, "Content-Encoding")) > 0 && !decompress {
			t.Fatal("a coded body passed without decompression")
		}
	})
}
