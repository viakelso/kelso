package kit_test

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"strconv"
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

// MultipartFiles: the fields, then each file as its own part, with the body assembled as the gateway streams it.
func TestMultipartFiles(t *testing.T) {
	files := []kit.StageInfo{{ID: "stg_a", Name: "a.png", Type: "image/png"}, {ID: "stg_b", Name: "b \"x\".pdf", Type: "application/pdf"}}
	data := [][]byte{[]byte("PNGDATA"), []byte("PDFDATA\r\n--not-a-boundary")}
	body := kit.MultipartFiles(files, func(i int) string { return "file" + strconv.Itoa(i) }, [][2]string{{"chat_id", "5"}})
	if len(body.Files) != 2 || body.Files[0].Stage != "stg_a" || len(body.Files[0].Gap) != 0 || body.Files[1].Stage != "stg_b" {
		t.Fatalf("files %+v", body.Files)
	}
	raw := append(append([]byte{}, body.Prefix...), data[0]...)
	raw = append(append(append(raw, body.Files[1].Gap...), data[1]...), body.Suffix...)
	_, params, err := mime.ParseMediaType(body.ContentType)
	if err != nil {
		t.Fatal(err)
	}
	mr := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
	var got []string
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		got = append(got, p.FormName()+"|"+p.FileName()+"|"+p.Header.Get("Content-Type")+"|"+string(b))
	}
	want := []string{"chat_id|||5", "file0|a.png|image/png|PNGDATA", "file1|b \"x\".pdf|application/pdf|" + string(data[1])}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("parts %q", got)
	}
}
