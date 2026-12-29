package opruntime

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

func decodeAll(t *testing.T, body, pointer string, maxb uint64) ([]byte, error) {
	t.Helper()
	return io.ReadAll(newJSONBase64Reader(strings.NewReader(body), pointer, maxb))
}

func TestJSONBase64(t *testing.T) {
	data := []byte("hello, file\x00\xff")
	std := base64.StdEncoding.EncodeToString(data)
	url := base64.RawURLEncoding.EncodeToString(data)
	cases := []struct {
		name, body, ptr string
		want            []byte
		code            problem.Code
	}{
		{"top", `{"data":"` + std + `"}`, "/data", data, ""},
		{"nested", `{"x":[1,{"a":"b"}],"result":{"meta":{"k":null},"content":"` + url + `","after":true}}`, "/result/content", data, ""},
		{"escaped key", `{"a/b":"` + std + `"}`, "/a~1b", data, ""},
		{"key escape in json", `{"data":"` + std + `"}`, "/data", data, ""},
		{"whitespace", "{ \"data\" :\n \"" + std + "\" }", "/data", data, ""},
		{"empty", `{"data":""}`, "/data", []byte{}, ""},
		{"missing", `{"other":"` + std + `"}`, "/data", nil, problem.UpstreamError},
		{"not a string", `{"data":42}`, "/data", nil, problem.UpstreamError},
		{"bad char", `{"data":"ab$d"}`, "/data", nil, problem.UpstreamError},
		{"data after pad", `{"data":"YQ==YQ=="}`, "/data", nil, problem.UpstreamError},
		{"truncated", `{"data":"` + std[:8], "/data", nil, problem.UpstreamError},
		{"over cap", `{"data":"` + std + `"}`, "/data", nil, problem.FileTooLarge},
		{"not json", `<html>`, "/data", nil, problem.UpstreamError},
		{"bad pointer", `{"data":"YQ=="}`, "data", nil, problem.UpstreamError},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			maxb := uint64(1 << 20)
			if c.name == "over cap" {
				maxb = uint64(len(data) - 1)
			}
			got, err := decodeAll(t, c.body, c.ptr, maxb)
			if c.code != "" {
				if kelso.CodeOf(err) != c.code {
					t.Fatalf("err %v, want %s", err, c.code)
				}
				return
			}
			if err != nil || !bytes.Equal(got, c.want) {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

func TestJSONBase64DeepNesting(t *testing.T) {
	body := strings.Repeat(`{"a":`, 200) + `"YQ=="` + strings.Repeat("}", 200)
	if _, err := decodeAll(t, `{"x":`+body+`,"data":"YQ=="}`, "/data", 100); err == nil {
		t.Fatal("deep nesting accepted")
	}
}

// Property: any bytes, either alphabet, padded or not, any chunking of the body decode to the same bytes.
func TestJSONBase64Property(t *testing.T) {
	encs := []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}
	for i := range 300 {
		data := make([]byte, (i*397)%4096)
		_, _ = rand.Read(data)
		enc := encs[i%len(encs)].EncodeToString(data)
		filler, _ := json.Marshal(map[string]any{"n": i, "s": strings.Repeat("\\\"x", i%10)})
		body := `{"before":` + string(filler) + `,"file":{"bytes":"` + enc + `"},"after":[1,2]}`
		var src io.Reader = strings.NewReader(body)
		if i%2 == 0 {
			src = iotest.OneByteReader(src)
		} else {
			src = iotest.HalfReader(src)
		}
		got, err := io.ReadAll(newJSONBase64Reader(src, "/file/bytes", uint64(len(data))))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("case %d (%d bytes): %v", i, len(data), err)
		}
	}
}

func FuzzJSONBase64(f *testing.F) {
	f.Add([]byte(`{"data":"aGVsbG8="}`), "/data", uint16(100))
	f.Add([]byte(`{"a":{"b":"aGVsbG8"}}`), "/a/b", uint16(3))
	f.Add([]byte(`{"a":[{"b":"A"}],"data":"_-8="}`), "/data", uint16(10))
	f.Fuzz(func(t *testing.T, body []byte, ptr string, maxb uint16) {
		got, err := io.ReadAll(newJSONBase64Reader(bytes.NewReader(body), ptr, uint64(maxb)))
		if err == nil && uint64(len(got)) > uint64(maxb) {
			t.Fatalf("decoded %d bytes over the cap %d", len(got), maxb)
		}
		if err != nil && kelso.CodeOf(err) == "" {
			t.Fatalf("untyped error %v", err)
		}
	})
}
