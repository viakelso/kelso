package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"testing"

	"viakelso.com/kelso/pkg/grant"
)

func specFor(file []byte, prefix, suffix []byte) grant.Upload {
	fh := sha256.Sum256(file)
	return grant.NewUpload("stg_test", fh[:], uint64(len(file)), prefix, suffix)
}

// slowReader returns at most n bytes a Read, so the reader sees many small chunks.
type slowReader struct {
	r io.Reader
	n int
}

func (s *slowReader) Read(p []byte) (int, error) { return s.r.Read(p[:min(len(p), s.n)]) }

func TestUploadReaderPassesTheApprovedBytes(t *testing.T) {
	prefix, suffix := []byte("--b\r\nContent-Disposition: form-data\r\n\r\n"), []byte("\r\n--b--\r\n")
	file := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320 000 bytes: more than the held part
	body := append(append(append([]byte{}, prefix...), file...), suffix...)
	r := newUploadReader(&slowReader{r: bytes.NewReader(body), n: 1000}, specFor(file, prefix, suffix))
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("the body changed on the way")
	}
	if failed, verified := r.state(); failed || !verified {
		t.Fatalf("failed %v verified %v", failed, verified)
	}
}

// Changed bytes after the approval: the reader fails before it returns the last UploadHold bytes, so the service
// never receives a complete request.
func TestUploadReaderHoldsBackTheEndOnAMismatch(t *testing.T) {
	prefix, suffix := []byte("P"), []byte("S")
	approved := bytes.Repeat([]byte{'a'}, 200<<10)
	changed := bytes.Clone(approved)
	changed[10] = 'b' // same size, other bytes
	body := append(append(append([]byte{}, prefix...), changed...), suffix...)
	r := newUploadReader(bytes.NewReader(body), specFor(approved, prefix, suffix))
	got, err := io.ReadAll(r)
	if !errors.Is(err, errUploadMismatch) {
		t.Fatalf("err %v", err)
	}
	if uint64(len(got)) > uint64(len(body))-UploadHold {
		t.Fatalf("released %d of %d bytes; the last %d must be held", len(got), len(body), UploadHold)
	}
	if failed, _ := r.state(); !failed {
		t.Fatal("not marked failed")
	}
}

func TestUploadReaderRefusesShortLongAndCutBodies(t *testing.T) {
	file := bytes.Repeat([]byte{'x'}, 1000)
	spec := specFor(file, nil, nil)
	cases := map[string]io.Reader{
		"short": bytes.NewReader(file[:999]),
		"long":  bytes.NewReader(append(bytes.Clone(file), 'y')),
		"cut":   io.MultiReader(bytes.NewReader(file[:500]), errReader{}),
	}
	for name, src := range cases {
		r := newUploadReader(src, spec)
		got, err := io.ReadAll(r)
		if !errors.Is(err, errUploadMismatch) {
			t.Errorf("%s: err %v", name, err)
		}
		if len(got) >= len(file) {
			t.Errorf("%s: released %d bytes", name, len(got))
		}
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("tunnel dropped") }

// An encoded file part: the verifier checks the raw bytes and the service gets them encoded; a changed byte still
// stops the body before its end.
func TestUploadReaderEncodesAfterVerifying(t *testing.T) {
	prefix, suffix := []byte(`{"content":"`), []byte(`"}`)
	file := bytes.Repeat([]byte("kelso\x00\xff"), 40000)
	spec := specFor(file, prefix, suffix)
	spec.Enc = grant.EncBase64
	body := append(append(append([]byte{}, prefix...), file...), suffix...)
	got, err := io.ReadAll(grant.EncodeBody(newUploadReader(&slowReader{r: bytes.NewReader(body), n: 999}, spec), spec))
	if err != nil {
		t.Fatal(err)
	}
	want := string(prefix) + base64.StdEncoding.EncodeToString(file) + string(suffix)
	if string(got) != want || uint64(len(got)) != spec.SentSize() {
		t.Fatal("the encoded body differs")
	}
	changed := bytes.Clone(body)
	changed[100] ^= 1
	got, err = io.ReadAll(grant.EncodeBody(newUploadReader(bytes.NewReader(changed), spec), spec))
	if !errors.Is(err, errUploadMismatch) || uint64(len(got)) >= spec.SentSize() {
		t.Fatalf("err %v, sent %d of %d", err, len(got), spec.SentSize())
	}
}

// filesSpec is a step of the files after a prefix, each further file after gap, and suffix.
func filesSpec(files [][]byte, prefix, gap, suffix []byte) (grant.Upload, []byte) {
	up := specFor(files[0], prefix, suffix)
	body := append(append([]byte{}, prefix...), files[0]...)
	gh := sha256.Sum256(gap)
	for i, f := range files[1:] {
		fh := sha256.Sum256(f)
		up.More = append(up.More, grant.UploadPart{GH: gh[:], GSz: uint64(len(gap)), Stg: "stg_more" + string(rune('a'+i)),
			FH: fh[:], FSz: uint64(len(f))})
		body = append(append(body, gap...), f...)
	}
	return up, append(body, suffix...)
}

// Several files in one step: the reader passes the approved body and fails, holding back the end, when any one file
// or gap differs.
func TestUploadReaderSeveralFiles(t *testing.T) {
	files := [][]byte{bytes.Repeat([]byte{'a'}, 100<<10), bytes.Repeat([]byte{'b'}, 3), bytes.Repeat([]byte{'c'}, 90<<10)}
	up, body := filesSpec(files, []byte("P"), []byte("|gap|"), []byte("S"))
	r := newUploadReader(&slowReader{r: bytes.NewReader(body), n: 777}, up)
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("approved body: %v", err)
	}
	for name, at := range map[string]int{"first file": 5, "middle file": 1 + 100<<10 + 5 + 1, "a gap": 1 + 100<<10 + 2,
		"last file": len(body) - 10} {
		bad := bytes.Clone(body)
		bad[at] ^= 1
		r := newUploadReader(bytes.NewReader(bad), up)
		got, err := io.ReadAll(r)
		if !errors.Is(err, errUploadMismatch) || uint64(len(got)) > uint64(len(bad))-UploadHold {
			t.Errorf("%s changed: err %v, released %d of %d", name, err, len(got), len(bad))
		}
	}
}
