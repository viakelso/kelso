package leakscan_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/conformance/testkit/canary"
)

// intn returns a uniform int in [0, n) from crypto/rand (17 Coding rules: no math/rand, even in tests).
func intn(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(v.Int64())
}

// run pushes data in the given chunk sizes (cycled) and returns what was released and whether a hit stopped it.
func run(s *leakscan.Stream, data []byte, sizes []int) ([]byte, bool) {
	var out []byte
	for i := 0; len(data) > 0; i++ {
		n := min(sizes[i%len(sizes)], len(data))
		r, hit := s.Push(data[:n])
		if hit {
			return out, true
		}
		out = append(out, r...)
		data = data[n:]
	}
	return append(out, s.Flush()...), false
}

func TestStreamFindsSplitSecret(t *testing.T) {
	secret := []byte(canary.New("stream"))
	for _, form := range leakscan.Forms(secret) {
		body := append(append(bytes.Repeat([]byte("a"), 100), form...), bytes.Repeat([]byte("z"), 100)...)
		// Every split point of the form across two chunks.
		for cut := 100; cut <= 100+len(form); cut++ {
			s := leakscan.NewStream([][]byte{secret}, false)
			out, hit := run(s, body, []int{cut, len(body)})
			if !hit {
				t.Fatalf("form %q split at %d not found", form, cut-100)
			}
			if bytes.Contains(out, form) || s.Hits() == 0 {
				t.Fatalf("released the form or counted nothing: hits %d", s.Hits())
			}
		}
	}
}

func TestStreamReleasesEverythingWithoutSecret(t *testing.T) {
	secret := []byte(canary.New("clean"))
	for range 200 {
		data := make([]byte, intn(5000))
		for i := range data {
			data[i] = byte(intn(256))
		}
		sizes := []int{1 + intn(300), 1 + intn(70), 1 + intn(2000)}
		out, hit := run(leakscan.NewStream([][]byte{secret}, intn(2) == 0), data, sizes)
		if hit || !bytes.Equal(out, data) {
			t.Fatalf("clean data changed (hit %v)", hit)
		}
	}
}

// TestStreamJSONBase64Alignments: a canary inside a file delivered as base64 in JSON (json_base64) is found at each
// of the three alignments, in both alphabets, whatever the chunking.
func TestStreamJSONBase64Alignments(t *testing.T) {
	secret := []byte(canary.New("b64file"))
	for _, enc := range []*base64.Encoding{base64.URLEncoding, base64.StdEncoding, base64.RawURLEncoding} {
		for k := range 3 {
			file := append(append(bytes.Repeat([]byte{0xfe}, 40+k), secret...), bytes.Repeat([]byte{0x01}, 37)...)
			doc, _ := json.Marshal(map[string]any{"size": len(file), "data": enc.EncodeToString(file)})
			for _, size := range []int{1, 7, 64, 4096} {
				if _, hit := run(leakscan.NewStream([][]byte{secret}, true), doc, []int{size}); !hit {
					t.Fatalf("alignment %d, chunk %d: canary not found in %s", k, size, enc.EncodeToString(nil))
				}
			}
		}
	}
}

func TestStreamStopsAfterHit(t *testing.T) {
	secret := []byte(canary.New("stop"))
	s := leakscan.NewStream([][]byte{secret}, false)
	if _, hit := s.Push(append([]byte("x"), secret...)); !hit {
		t.Fatal("no hit")
	}
	if out, hit := s.Push([]byte("more")); out != nil || !hit {
		t.Fatal("a stream released bytes after a hit")
	}
	if s.Flush() != nil {
		t.Fatal("flush after a hit released bytes")
	}
}

func TestContains(t *testing.T) {
	secret := []byte(canary.New("loc"))
	loc := "https://storage.example/obj?token=" + base64.URLEncoding.EncodeToString(secret)
	if leakscan.Contains([][]byte{secret}, []byte(loc)) == 0 {
		t.Fatal("base64 form in a Location not found")
	}
	if leakscan.Contains([][]byte{secret}, []byte("https://storage.example/obj?sig=abc")) != 0 {
		t.Fatal("false hit")
	}
}

func FuzzStream(f *testing.F) {
	f.Add([]byte("hello world"), uint8(3), false)
	f.Add([]byte(canary.New("fz")), uint8(1), true)
	secret := []byte(canary.New("fuzz"))
	f.Fuzz(func(t *testing.T, data []byte, size uint8, b64 bool) {
		s := leakscan.NewStream([][]byte{secret}, b64)
		out, hit := run(s, data, []int{int(size) + 1})
		if !hit && !bytes.Equal(out, data) {
			t.Fatal("clean data changed")
		}
		if hit && bytes.Contains(out, secret) {
			t.Fatal("released the secret")
		}
	})
}

// A json_base64 body in the standard alphabet, with '/' written as "\/" (JSON's optional escape), is found at
// every alignment; and a hit counts once per place, however many forms overlap there.
func TestStreamJSONBase64StdEscaped(t *testing.T) {
	secret := []byte("tok_\xff\xff\xfe\xfb-secret-0123456789")
	for k := range 3 {
		raw := append(append(bytes.Repeat([]byte{'p'}, k), secret...), "suffix"...)
		enc := base64.StdEncoding.EncodeToString(raw)
		if !bytes.Contains([]byte(enc), []byte("/")) {
			t.Fatalf("alignment %d: no '/' in %s", k, enc)
		}
		body := []byte(`{"data":"` + strings.ReplaceAll(enc, "/", `\/`) + `"}`)
		s := leakscan.NewStream([][]byte{secret}, true)
		if _, hit := run(s, body, []int{7, 3, 64}); !hit {
			t.Fatalf("alignment %d: escaped standard base64 not found", k)
		}
		if s.Hits() != 1 {
			t.Errorf("alignment %d: %d hits for one place", k, s.Hits())
		}
		if n := leakscan.Contains([][]byte{secret}, []byte(enc)); n != 1 {
			t.Errorf("alignment %d: Contains counted %d places", k, n)
		}
	}
}
