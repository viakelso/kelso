package opruntime

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// checkEncoded runs the files tier's binary check on the encoded fields that aren't UTF-8 text: a UTF-16 part the
// check decodes is given back as UTF-8 for the content filter to screen; a value the rules refuse is emptied and
// named; UTF-8 text, a value that isn't base64 and one the rules let through are left for the filter.
func TestCheckEncoded(t *testing.T) {
	enc := []manifest.EncodedField{{Key: "data", Encoding: manifest.EncodingBase64URL}}
	utf16 := []byte{0xff, 0xfe, 'c', 0, 'o', 0, 'd', 0, 'e', 0}
	png := []byte{0x89, 'P', 'N', 'G', 0, 0, 0xff, 0xfe}
	pdf := []byte("%PDF-1.7\x00\x01\x02")
	b64 := func(b []byte) string { return base64.URLEncoding.EncodeToString(b) }
	body := `{"id":"m1","n":12345678901234567890,"payload":{"parts":[` +
		`{"body":{"data":"` + b64([]byte("Your code is 482913")) + `"}},` +
		`{"body":{"data":"` + b64(utf16) + `"}},` +
		`{"body":{"data":"` + b64(png) + `"}},` +
		`{"body":{"data":"` + b64(pdf) + `"}},` +
		`{"body":{"data":"%%not base64%%"}}]}}`
	var checked [][]byte
	check := func(_ string, b []byte) (string, bool, error) {
		checked = append(checked, b)
		switch b[0] {
		case 0xff:
			return "code", true, nil
		case '%':
			return "", false, kelso.New(problem.WithheldByFilter, "printable runs")
		}
		return "", false, nil
	}
	out, withheld := checkEncoded(json.RawMessage(body), enc, check, "body")
	if len(checked) != 3 {
		t.Fatalf("checked %d values, want the three that aren't UTF-8 text", len(checked))
	}
	var got struct {
		N       json.Number `json:"n"`
		Payload struct {
			Parts []struct {
				Body struct {
					Data string `json:"data"`
				} `json:"body"`
			} `json:"parts"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	p := got.Payload.Parts
	if got.N != "12345678901234567890" || p[0].Body.Data != b64([]byte("Your code is 482913")) ||
		p[1].Body.Data != b64([]byte("code")) || p[2].Body.Data != b64(png) || p[3].Body.Data != "" ||
		p[4].Body.Data != "%%not base64%%" {
		t.Fatalf("output %s", out)
	}
	if len(withheld) != 1 || withheld["body.payload.parts[3].body.data"] != string(problem.WithheldByFilter) {
		t.Fatalf("withheld %v", withheld)
	}
	// Nothing to check: the body's bytes are kept as they came; without a files policy, nothing changes.
	text := `{"data":"` + b64([]byte("plain text")) + `" }`
	if out, w := checkEncoded(json.RawMessage(text), enc, check, "body"); string(out) != text || w != nil {
		t.Fatalf("text only: %s %v", out, w)
	}
	if out, w := checkEncoded(json.RawMessage(body), enc, nil, "body"); string(out) != body || w != nil {
		t.Fatalf("no policy: %s %v", out, w)
	}
}
