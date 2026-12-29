package manifest

import (
	"slices"
	"testing"
)

func rawContentManifest() Manifest {
	m := twoHostRaw()
	m.Raw.Encoded = []RawEncoded{{Prefix: "/mail/v1/users/me/", Key: "data", Encoding: EncodingBase64URL},
		{Prefix: "/drive/v3/", Key: "image", Encoding: EncodingBase64}}
	m.Raw.Content = []RawContent{{Match: HTTPMatch{Methods: []string{"GET"}, Path: "/mail/v1/users/me/messages/*"},
		Content: ContentMap{Item: &ItemMap{Path: "", Sender: "payload.headers[name=From].value"}}}}
	return m
}

func TestRawContentFor(t *testing.T) {
	m := rawContentManifest()
	if fs := Lint(m); len(fs) != 0 {
		t.Fatalf("lint: %v", fs)
	}
	data := EncodedField{Key: "data", Encoding: EncodingBase64URL}
	cases := []struct {
		method, path string
		item         bool
		encoded      []EncodedField
	}{
		{"GET", "/mail/v1/users/me/messages/m1", true, []EncodedField{data}},
		{"GET", "/mail/v1/users/me/messages/m1/", true, []EncodedField{data}}, // spelled loosely
		{"GET", "/mail/v1/users/me/messages/m1/attachments/a1", false, []EncodedField{data}},
		{"POST", "/mail/v1/users/me/messages/m1", false, []EncodedField{data}},
		{"GET", "/drive/v3/files/f1", false, []EncodedField{{Key: "image", Encoding: EncodingBase64}}},
		{"GET", "/calendar/v3/users/me/calendarList", false, nil},
	}
	for _, c := range cases {
		cm := m.Raw.ContentFor(c.method, c.path)
		if c.item == false && c.encoded == nil {
			if cm != nil {
				t.Errorf("%s %s: %+v", c.method, c.path, cm)
			}
			continue
		}
		if cm == nil || (cm.Item != nil) != c.item || !slices.Equal(cm.Encoded, c.encoded) {
			t.Errorf("%s %s: %+v", c.method, c.path, cm)
		}
	}
	// The manifest's map isn't shared with the caller's.
	cm := m.Raw.ContentFor("GET", "/mail/v1/users/me/messages/m1")
	cm.Encoded[0].Key = "x"
	if m.Raw.Content[0].Content.Encoded != nil {
		t.Fatal("ContentFor wrote to the manifest")
	}
}

func TestRawContentLint(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Manifest)
	}{
		{"no key", func(m *Manifest) { m.Raw.Encoded[0].Key = "" }},
		{"unknown encoding", func(m *Manifest) { m.Raw.Encoded[0].Encoding = "hex" }},
		{"prefix outside the raw prefixes", func(m *Manifest) { m.Raw.Encoded[0].Prefix = "/photos/" }},
		{"bad glob", func(m *Manifest) { m.Raw.Content[0].Match.Path = "messages" }},
		{"no methods", func(m *Manifest) { m.Raw.Content[0].Match.Methods = nil }},
		{"content's encoding", func(m *Manifest) {
			m.Raw.Content[0].Content.Encoded = []EncodedField{{Key: "data", Encoding: "rot13"}}
		}},
	}
	for _, c := range cases {
		m := rawContentManifest()
		c.edit(&m)
		got := codes(Lint(m))
		if !slices.Contains(got, "raw_encoded_invalid") && !slices.Contains(got, "raw_content_invalid") {
			t.Errorf("%s: lint %v", c.name, got)
		}
	}
}
