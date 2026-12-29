package grant

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"testing"
)

// filesUpload is a step of three files: prefix ‖ a ‖ gap1 ‖ b ‖ gap2 ‖ c ‖ suffix, b and c under encs.
func filesUpload(a, b, c []byte, encB, encC string) (Upload, []byte) {
	prefix, gap1, gap2, suffix := []byte("P:"), []byte("|g1|"), []byte("|g2|"), []byte(":S")
	ha, hb, hc := sha256.Sum256(a), sha256.Sum256(b), sha256.Sum256(c)
	hg1, hg2 := sha256.Sum256(gap1), sha256.Sum256(gap2)
	u := NewUpload("stg_a", ha[:], uint64(len(a)), prefix, suffix)
	u.More = []UploadPart{
		{GH: hg1[:], GSz: uint64(len(gap1)), Stg: "stg_b", FH: hb[:], FSz: uint64(len(b)), Enc: encB},
		{GH: hg2[:], GSz: uint64(len(gap2)), Stg: "stg_c", FH: hc[:], FSz: uint64(len(c)), Enc: encC},
	}
	var body []byte
	for _, p := range [][]byte{prefix, a, gap1, b, gap2, c, suffix} {
		body = append(body, p...)
	}
	return u, body
}

func TestUploadFilesSegmentsAndSizes(t *testing.T) {
	a, b, c := []byte("aaaa"), bytes.Repeat([]byte{7}, 100), []byte("c")
	u, body := filesUpload(a, b, c, EncBase64MIME, "")
	if u.BodySize() != uint64(len(body)) {
		t.Fatalf("BodySize %d, body %d", u.BodySize(), len(body))
	}
	if got := u.Stages(); len(got) != 3 || got[0] != "stg_a" || got[2] != "stg_c" {
		t.Fatalf("Stages %v", got)
	}
	sent, err := io.ReadAll(EncodeBody(&chunky{bytes.NewReader(body), 7}, u))
	if err != nil {
		t.Fatal(err)
	}
	want := "P:aaaa|g1|" + mimeWrap(base64.StdEncoding.EncodeToString(b)) + "|g2|c:S"
	if string(sent) != want || uint64(len(sent)) != u.SentSize() {
		t.Fatalf("sent %q (SentSize %d)", sent, u.SentSize())
	}
	// Two MIME files each start their own lines.
	u2, body2 := filesUpload(a, b, b, EncBase64MIME, EncBase64MIME)
	sent, _ = io.ReadAll(EncodeBody(bytes.NewReader(body2), u2))
	w := mimeWrap(base64.StdEncoding.EncodeToString(b))
	if string(sent) != "P:aaaa|g1|"+w+"|g2|"+w+":S" {
		t.Fatalf("two MIME files: %q", sent)
	}
}

func TestUploadFilesValidateAndPeer(t *testing.T) {
	g := sampleGrant()
	u, _ := filesUpload([]byte("a"), []byte("b"), []byte("c"), "", "")
	g.Act.Xfer, g.Act.Up = XferUpload, &u
	if err := Validate(g); err != nil {
		t.Fatalf("valid: %v", err)
	}
	b, err := Encode(g)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(b)
	if err != nil || len(back.Act.Up.More) != 2 || back.Act.Up.More[1].Stg != "stg_c" {
		t.Fatalf("round trip: %v %+v", err, back.Act.Up)
	}
	for name, mut := range map[string]func(u *Upload){
		"a stage twice":   func(u *Upload) { u.More[1].Stg = "stg_a" },
		"short gap hash":  func(u *Upload) { u.More[0].GH = u.More[0].GH[:31] },
		"large gap":       func(u *Upload) { u.More[0].GSz = MaxUploadFrame + 1 },
		"unknown enc":     func(u *Upload) { u.More[0].Enc = "hex" },
		"no stage":        func(u *Upload) { u.More[0].Stg = "" },
		"file over a cap": func(u *Upload) { u.More[1].FSz = MaxFileBytes + 1 },
	} {
		g := sampleGrant()
		x, _ := filesUpload([]byte("a"), []byte("b"), []byte("c"), "", "")
		mut(&x)
		g.Act.Xfer, g.Act.Up = XferUpload, &x
		if err := Validate(g); RefusalCode(err) != RefusalGrantInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := CheckFilePeer(g, UploadPartsProtocol); RefusalCode(err) != RefusalGrantInvalid {
		t.Fatalf("a broker without several files got the grant: %v", err)
	}
	if err := CheckFilePeer(g, UploadFilesProtocol); err != nil {
		t.Fatal(err)
	}
}

// The digest of several files binds every gap and file, and a one-file step keeps the v1 digest.
func TestUploadFilesDigest(t *testing.T) {
	h := http.Header{}
	u, _ := filesUpload([]byte("a"), []byte("b"), []byte("c"), "", "")
	base, err := UploadRequestHash("POST", "https://api.example/u", h, u)
	if err != nil {
		t.Fatal(err)
	}
	for i, m := range []func(u *Upload){
		func(u *Upload) { u.More[0].GSz++ },
		func(u *Upload) { u.More[1].FH = u.FH },
		func(u *Upload) { u.More[1].Enc = EncBase64 },
		func(u *Upload) { u.More = u.More[:1] },
		func(u *Upload) { u.More[0], u.More[1] = u.More[1], u.More[0] },
	} {
		x, _ := filesUpload([]byte("a"), []byte("b"), []byte("c"), "", "")
		m(&x)
		got, _ := UploadRequestHash("POST", "https://api.example/u", h, x)
		if bytes.Equal(got, base) {
			t.Errorf("mutation %d left the hash unchanged", i)
		}
	}
	one := sampleUpload()
	d1, _ := UploadDigest(one)
	one.More = []UploadPart{}
	d2, _ := UploadDigest(one)
	if !bytes.Equal(d1, d2) {
		t.Fatal("an empty more changed a one-file digest")
	}
}
