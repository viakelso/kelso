package grant

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
)

type chunky struct {
	r io.Reader
	n int
}

func (c *chunky) Read(p []byte) (int, error) { return c.r.Read(p[:min(len(p), c.n)]) }

func encSpec(enc string, file, prefix, suffix []byte) Upload {
	fh := sha256.Sum256(file)
	u := NewUpload("stg_x", fh[:], uint64(len(file)), prefix, suffix)
	u.Enc = enc
	return u
}

func mimeWrap(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 76 {
		if i > 0 {
			b.WriteString("\r\n")
		}
		b.WriteString(s[i:min(len(s), i+76)])
	}
	return b.String()
}

func TestEncodeBodyEncodesOnlyTheFilePart(t *testing.T) {
	prefix, suffix := []byte(`{"content":"`), []byte(`"}`)
	for _, size := range []int{0, 1, 2, 3, 56, 57, 58, 76, 100, 48<<10 + 1, 200 << 10} {
		file := make([]byte, size)
		for i := range file {
			file[i] = byte(i*7 + i/3)
		}
		body := append(append(append([]byte{}, prefix...), file...), suffix...)
		std := base64.StdEncoding.EncodeToString(file)
		for enc, want := range map[string]string{EncBase64: std, EncBase64MIME: mimeWrap(std)} {
			u := encSpec(enc, file, prefix, suffix)
			for _, step := range []int{1, 5, 4096, 1 << 20} {
				got, err := io.ReadAll(EncodeBody(&chunky{bytes.NewReader(body), step}, u))
				if err != nil {
					t.Fatalf("%s size %d step %d: %v", enc, size, step, err)
				}
				exp := string(prefix) + want + string(suffix)
				if string(got) != exp {
					t.Fatalf("%s size %d step %d: body differs", enc, size, step)
				}
				if uint64(len(got)) != u.SentSize() {
					t.Fatalf("%s size %d: SentSize %d, sent %d", enc, size, u.SentSize(), len(got))
				}
			}
		}
	}
}

func TestEncodeBodyPassesErrorsAndRaw(t *testing.T) {
	boom := errors.New("boom")
	u := encSpec(EncBase64, []byte("abcdef"), nil, nil)
	_, err := io.ReadAll(EncodeBody(io.MultiReader(strings.NewReader("abc"), &failing{boom}), u))
	if !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
	if _, err := io.ReadAll(EncodeBody(strings.NewReader("abc"), u)); err == nil {
		t.Fatal("a short body passed")
	}
	raw := encSpec("", []byte("x"), nil, nil)
	r := strings.NewReader("x")
	if EncodeBody(r, raw) != io.Reader(r) {
		t.Fatal("a raw spec wraps the body")
	}
	if ValidEnc("base32") || !ValidEnc(EncBase64MIME) {
		t.Fatal("ValidEnc")
	}
}

type failing struct{ err error }

func (f *failing) Read([]byte) (int, error) { return 0, f.err }
