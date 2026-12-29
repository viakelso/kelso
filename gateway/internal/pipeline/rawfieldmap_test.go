package pipeline

import (
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

// A raw response's field map: every string runs through the detectors, and the manifest's map moves under "body"
// (items, authors, PII), its scope and encoded fields as written.
func TestRawFieldMap(t *testing.T) {
	bin := manifest.EncodedField{Key: "body_base64", Encoding: manifest.EncodingBase64}
	if fm := rawFieldMap(nil); !fm.AllStrings || fm.FreeText != nil || fm.Item != nil || !slices.Equal(fm.Encoded, []manifest.EncodedField{bin}) {
		t.Fatalf("no manifest map: %+v", fm)
	}
	enc := []manifest.EncodedField{{Key: "data", Encoding: manifest.EncodingBase64URL}}
	fm := rawFieldMap(&manifest.ContentMap{
		FreeText: []string{"snippet", "[*].text"},
		Authors:  map[string]string{"snippet": "from"},
		PII:      map[string]string{"from": "email"},
		Conf:     &manifest.ConfMap{FromField: "visibility"},
		Item:     &manifest.ItemMap{Path: "messages[*]", Sender: "payload.headers[name=From].value"},
		Scope:    map[string]string{"labels": "labelIds"},
		Encoded:  enc,
	})
	if !fm.AllStrings || !slices.Equal(fm.FreeText, []string{"body.snippet", "body[*].text"}) ||
		fm.Authors["body.snippet"] != "body.from" || fm.PII["body.from"] != "email" ||
		fm.Conf.FromField != "body.visibility" || fm.Item.Path != "body.messages[*]" ||
		fm.Item.Sender != "payload.headers[name=From].value" || fm.Scope["labels"] != "labelIds" ||
		!slices.Equal(fm.Encoded, append(slices.Clone(enc), bin)) {
		t.Fatalf("field map: %+v", fm)
	}
	if fm := rawFieldMap(&manifest.ContentMap{Item: &manifest.ItemMap{Path: ""}}); fm.Item.Path != "body" {
		t.Fatalf("root item: %+v", fm.Item)
	}
}
