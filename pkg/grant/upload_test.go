package grant

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"testing"
)

func sampleUpload() Upload {
	fh := sha256.Sum256([]byte("file bytes"))
	return NewUpload("stg_01", fh[:], 10, []byte("--b\r\n"), []byte("\r\n--b--\r\n"))
}

func TestUploadValidate(t *testing.T) {
	ok := sampleGrant()
	up := sampleUpload()
	ok.Act.Xfer, ok.Act.Up = XferUpload, &up
	if err := Validate(ok); err != nil {
		t.Fatalf("valid upload grant: %v", err)
	}
	cases := map[string]func(g *Grant){
		"up without xfer":   func(g *Grant) { g.Act.Xfer = "" },
		"xfer without up":   func(g *Grant) { g.Act.Up = nil },
		"short file hash":   func(g *Grant) { u := *g.Act.Up; u.FH = u.FH[:31]; g.Act.Up = &u },
		"no stage":          func(g *Grant) { u := *g.Act.Up; u.Stg = ""; g.Act.Up = &u },
		"file over the cap": func(g *Grant) { u := *g.Act.Up; u.FSz = MaxFileBytes + 1; g.Act.Up = &u },
		"large prefix":      func(g *Grant) { u := *g.Act.Up; u.PSz = MaxUploadFrame + 1; g.Act.Up = &u },
		"unknown encoding":  func(g *Grant) { u := *g.Act.Up; u.Enc = "base32"; g.Act.Up = &u },
		"a read":            func(g *Grant) { g.Cls.Kind = "read" },
		"redirects":         func(g *Grant) { g.Lim = &Limits{Redir: u64(1)} },
		"download xfer":     func(g *Grant) { g.Act.Xfer = XferBody },
	}
	for name, mut := range cases {
		g := sampleGrant()
		u := sampleUpload()
		g.Act.Xfer, g.Act.Up = XferUpload, &u
		mut(&g)
		if err := Validate(g); RefusalCode(err) != RefusalGrantInvalid {
			t.Errorf("%s: got %v, want grant_invalid", name, err)
		}
	}
}

func TestUploadRoundTrip(t *testing.T) {
	g := sampleGrant()
	up := sampleUpload()
	g.Act.Xfer, g.Act.Up = XferUpload, &up
	b, err := Encode(g)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if back.Act.Up == nil || back.Act.Up.Stg != "stg_01" || !bytes.Equal(back.Act.Up.FH, up.FH) || back.Act.Up.SSz != up.SSz {
		t.Fatalf("round trip lost the upload spec: %+v", back.Act.Up)
	}
}

// The upload digest binds every part: changing the file hash, a size or a frame changes the request hash.
func TestUploadRequestHashBindsTheFile(t *testing.T) {
	up := sampleUpload()
	h := http.Header{"Content-Type": {"multipart/form-data; boundary=b"}}
	base, err := UploadRequestHash("POST", "https://api.example/upload", h, up)
	if err != nil {
		t.Fatal(err)
	}
	other := sha256.Sum256([]byte("other bytes"))
	muts := []func(u *Upload){
		func(u *Upload) { u.FH = other[:] },
		func(u *Upload) { u.FSz++ },
		func(u *Upload) { u.PSz++ },
		func(u *Upload) { u.SH = other[:] },
	}
	for i, m := range muts {
		u := sampleUpload()
		m(&u)
		got, err := UploadRequestHash("POST", "https://api.example/upload", h, u)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(got, base) {
			t.Errorf("mutation %d left the request hash unchanged", i)
		}
	}
	// It is not the hash of any plain body.
	plain, _ := RequestHash("POST", "https://api.example/upload", h, []byte("--b\r\nfile bytes\r\n--b--\r\n"))
	if bytes.Equal(plain, base) {
		t.Fatal("upload hash equals a plain request hash")
	}
}

func TestUploadPeerAndRoute(t *testing.T) {
	g := sampleGrant()
	up := sampleUpload()
	g.Act.Xfer, g.Act.Up = XferUpload, &up
	if err := CheckFilePeer(g, FileProtocol); RefusalCode(err) != RefusalGrantInvalid {
		t.Fatalf("a downloads-only broker must not get an upload grant: %v", err)
	}
	if err := CheckFilePeer(g, UploadProtocol); err != nil {
		t.Fatal(err)
	}
	if err := CheckUploadXfer(g, false); RefusalCode(err) != RefusalXferMismatch {
		t.Fatalf("upload grant on a plain route: %v", err)
	}
	if err := CheckUploadXfer(sampleGrant(), true); RefusalCode(err) != RefusalXferMismatch {
		t.Fatalf("plain grant on an upload route: %v", err)
	}
	if err := CheckUploadXfer(g, true); err != nil {
		t.Fatal(err)
	}
}
