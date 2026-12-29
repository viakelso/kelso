package manifest_test

import (
	"errors"
	"os"
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

func mailManifest(t *testing.T) manifest.Manifest {
	t.Helper()
	b, err := os.ReadFile("../../api/manifests/mail/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The mail manifest's file ops pass the router's checks; an owner verb, or a file or upload mark on the wrong verb or
// op, is refused (32 Attachments, Held mail).
func TestMailFileRoutes(t *testing.T) {
	m := mailManifest(t)
	if _, err := manifest.NewRouter(m); err != nil {
		t.Fatalf("the mail manifest: %v", err)
	}
	op := func(m manifest.Manifest, id string) int {
		i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == id })
		if i < 0 {
			t.Fatalf("no op %s", id)
		}
		return i
	}
	for name, mut := range map[string]func(m *manifest.Manifest){
		"an owner verb": func(m *manifest.Manifest) {
			i := op(*m, "mail.message.list")
			m.Ops[i].Routes = append(slices.Clone(m.Ops[i].Routes), manifest.Route{Verb: "intake.held"})
		},
		"file on another verb": func(m *manifest.Manifest) {
			i := op(*m, "mail.attachment.download")
			rs := slices.Clone(m.Ops[i].Routes)
			for j := range rs {
				rs[j].File = rs[j].Verb == "imap.fetch_meta" || rs[j].File
			}
			rs = append(rs, manifest.Route{Verb: "imap.fetch_meta", File: true})
			m.Ops[i].Routes = rs
		},
		"file on a read op without a download": func(m *manifest.Manifest) {
			i := op(*m, "mail.message.get")
			m.Ops[i].Routes = append(slices.Clone(m.Ops[i].Routes), manifest.Route{Verb: "imap.fetch_part", File: true})
		},
	} {
		c := mailManifest(t)
		mut(&c)
		if _, err := manifest.NewRouter(c); !errors.Is(err, manifest.ErrInvalidRoutes) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
