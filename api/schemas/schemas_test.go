package schemas_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"viakelso.com/kelso/api/schemas"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/latency"
)

func compile(t *testing.T) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.EventV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("event.v1.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("event.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(s *jsonschema.Schema, doc string) error {
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(doc)))
	if err != nil {
		return err
	}
	return s.Validate(inst)
}

func TestEventSchema(t *testing.T) {
	s := compile(t)
	id, _ := eventref.EventID(eventref.Item{Connection: "con_gitlab_main", Type: "gitlab.issue", ID: "gitlab:42#118", Version: "v1"})
	ref, _ := eventref.ItemRef(eventref.Item{Connection: "con_gitlab_main", Type: "gitlab.issue", ID: "gitlab:42#118"})
	full := `{"id":"` + id + `","type":"issue.updated",
	  "source":{"connection":"con_gitlab_main","kind":"gitlab.issue.changed","watch":"wat_x"},
	  "subject":{"type":"gitlab.issue","id":"gitlab:42#118","ref":"` + ref + `","version":"2026-12-06T09:12:03Z","url":"https://git.example/x"},
	  "time":"2026-12-06T09:12:03Z","seen":"2026-12-06T09:12:31Z","actor":{"id":"u1","trusted":false,"self":false},
	  "item":{"title":"t"},"changes":["state"],
	  "screening":{"pipeline":"p","fields":[],"unscreened":[],"escaped_markers":0,"items":[{"path":"item","ref":"` + ref + `"}]},
	  "taint":"base"}`
	thin := `{"id":"` + id + `","type":"issue.updated","source":{"connection":"con_gitlab_main","kind":"gitlab.issue.changed"},
	  "subject":{"type":"gitlab.issue","id":"gitlab:42#118","version":"\"3181161784712000\""},"time":"2026-12-06T09:12:03Z","seen":"2026-12-06T09:12:31Z","taint":"none"}`
	system := `{"id":"` + id + `","type":"approval.requested","time":"2026-12-06T09:12:03Z","subject":"apr_x","data":{"op":"x@1"}}`
	gap := `{"id":"` + id + `","type":"subscription.gap","time":"2026-12-06T09:12:03Z","subject":"sub_x","data":{"sources":[]}}`
	attributed := strings.Replace(strings.Replace(full, `"actor":{"id":"u1","trusted":false,"self":false}`,
		`"actor":{"id":"u1","trusted":false,"self":true,"via":{"kind":"agent","app":"app_board"}}`, 1),
		`"url":"https://git.example/x"`, `"url":"https://git.example/x","args":{"project":42,"iid":118,"draft":false,"repo":"a/b"}`, 1)
	if attributed == full {
		t.Fatal("the attributed sample is the full one")
	}
	for name, doc := range map[string]string{"full": full, "thin": thin, "system": system, "gap": gap, "attributed": attributed} {
		if err := validate(s, doc); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"unknown type":        `{"id":"` + id + `","type":"issue.vanished","source":{"connection":"con_a","kind":"k"},"subject":{"type":"t","id":"1"},"time":"2026-12-06T09:12:03Z","seen":"2026-12-06T09:12:31Z","taint":"none"}`,
		"system as service":   `{"id":"` + id + `","type":"approval.requested","source":{"connection":"con_a","kind":"k"},"subject":{"type":"t","id":"1"},"time":"2026-12-06T09:12:03Z","seen":"2026-12-06T09:12:31Z","taint":"none"}`,
		"bad id":              `{"id":"evt_X","type":"approval.requested","time":"2026-12-06T09:12:03Z","subject":"apr_x","data":{}}`,
		"extra field":         `{"id":"` + id + `","type":"approval.requested","time":"2026-12-06T09:12:03Z","subject":"apr_x","data":{},"secret":"x"}`,
		"service no taint":    `{"id":"` + id + `","type":"issue.updated","source":{"connection":"con_a","kind":"k"},"subject":{"type":"t","id":"1"},"time":"2026-12-06T09:12:03Z","seen":"2026-12-06T09:12:31Z"}`,
		"actor without self":  strings.Replace(full, `,"self":false}`, `}`, 1),
		"via without kind":    strings.Replace(full, `"trusted":false,"self":false}`, `"trusted":false,"self":true,"via":{"app":"app_x"}}`, 1),
		"via unknown kind":    strings.Replace(full, `"trusted":false,"self":false}`, `"trusted":false,"self":true,"via":{"kind":"user"}}`, 1),
		"args with an object": strings.Replace(full, `"url":"https://git.example/x"`, `"url":"https://git.example/x","args":{"a":{"b":1}}`, 1),
		"version with spaces": `{"id":"` + id + `","type":"issue.updated","source":{"connection":"con_a","kind":"k"},"subject":{"type":"t","id":"1","version":"a b"},"time":"2026-12-06T09:12:03Z","seen":"2026-12-06T09:12:31Z","taint":"none"}`,
		"subject extra field": `{"id":"` + id + `","type":"issue.updated","source":{"connection":"con_a","kind":"k"},"subject":{"type":"t","id":"1","body":"x"},"time":"2026-12-06T09:12:03Z","seen":"2026-12-06T09:12:31Z","taint":"none"}`,
	} {
		if err := validate(s, doc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The schema's type enums are the vocabulary of pkg/latency.
func TestSchemaFollowsVocabulary(t *testing.T) {
	var doc struct {
		Defs map[string]struct {
			Enum []string `json:"enum"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(schemas.EventV1, &doc); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(doc.Defs["service_type"].Enum, latency.ServiceTypes()) {
		t.Error("event.v1.json service_type differs from pkg/latency")
	}
	sys := slices.Clone(doc.Defs["system_type"].Enum)
	slices.Sort(sys)
	if !slices.Equal(sys, latency.SystemTypes()) {
		t.Error("event.v1.json system_type differs from pkg/latency")
	}
	var lat struct {
		Classes map[string]int `json:"classes"`
	}
	if err := json.Unmarshal(schemas.LatencyClasses, &lat); err != nil || lat.Classes["chat"] != 30 {
		t.Fatalf("latency-classes.json: %v", err)
	}
}
