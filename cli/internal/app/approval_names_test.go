package app

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// A person can recognise the requester in both CLI views, and still compare its stable ids.
func TestApprovalRequesterNames(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.tty = true
	const id = "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	a := approval(id, "Comment on an issue")
	a.Requester.Leaf, a.Requester.Root = "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa", "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	leaf, root := `laptop\u{202E}`, "Ann"
	a.Requester.LeafName, a.Requester.RootName = &leaf, &root
	h.g.Approvals[id] = a
	for _, args := range [][]string{{"approvals", "list"}, {"approvals", "show", id}} {
		r := h.run(args...)
		if r.code != 0 || !strings.Contains(r.out, strconv.Quote(leaf)) || !strings.Contains(r.out, root) {
			t.Fatalf("%v: %d %s", args, r.code, r.out)
		}
		if args[1] == "show" && (strings.Index(r.out, strconv.Quote(leaf)) > strings.Index(r.out, a.Requester.Leaf) || !strings.Contains(r.out, a.Requester.Root)) {
			t.Fatalf("names must lead, with ids retained: %s", r.out)
		}
	}
	a.Requester.LeafName, a.Requester.RootName = nil, nil
	for _, plain := range []bool{false, true} {
		for _, command := range []string{"list", "show"} {
			args := []string{"approvals", command}
			if command == "show" {
				args = append(args, id)
			}
			if plain {
				args = append(args, "--plain")
			}
			r := h.run(args...)
			if r.code != 0 || !strings.Contains(r.out, a.Requester.Leaf) || !strings.Contains(r.out, a.Requester.Root) || strings.Contains(r.out, strconv.Quote(a.Requester.Leaf)) || strings.Contains(r.out, strconv.Quote(a.Requester.Root)) {
				t.Fatalf("unnamed requester %v: %d %s", args, r.code, r.out)
			}
		}
	}

}

// Chosen names never replace or resemble the independent requester IDs.
func TestApprovalRequesterNamesKeepIdentity(t *testing.T) {
	for _, plain := range []bool{false, true} {
		t.Run(fmt.Sprintf("plain=%v", plain), func(t *testing.T) {
			h := newHarness(t)
			h.login()
			h.tty = true
			names := []string{"Same name", "Same name", "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa", `A "quoted" name`, strings.Repeat("long name ", 40)}
			for i, name := range names {
				id := "apr_" + strings.Repeat(string(rune('a'+i)), 26)
				a := approval(id, "Comment on an issue")
				a.Requester.Leaf = "dev_" + strings.Repeat(string(rune('f'+i)), 26)
				kind := "device"
				if i == 2 {
					a.Requester.Leaf = "agt_" + strings.Repeat("z", 26)
					kind = "agent"
				}
				a.Requester.Root = "usr_" + strings.Repeat(string(rune('k'+i)), 26)
				appID := "app_" + strings.Repeat(string(rune('p'+i)), 26)
				a.Requester.App = &appID
				a.Requester.LeafName, a.Requester.RootName, a.Requester.AppName = &name, &name, &name
				h.g.Approvals[id] = a
				for _, command := range []string{"list", "show"} {
					args := []string{"approvals", command}
					if command == "show" {
						args = append(args, id)
					}
					if plain {
						args = append(args, "--plain")
					}
					r := h.run(args...)
					if r.code != 0 {
						t.Fatalf("%v: %d %s", args, r.code, r.out)
					}
					shown := name
					if !plain && len([]rune(shown)) > 48 {
						shown = string([]rune(shown)[:47]) + "…"
					}
					for _, kind := range []string{kind, "person", "app"} {
						if !strings.Contains(r.out, kind+" "+strconv.Quote(shown)) {
							t.Fatalf("%v: missing marked %s name: %s", args, kind, r.out)
						}
					}
					for _, actual := range []string{a.Requester.Leaf, a.Requester.Root, *a.Requester.App} {
						if !strings.Contains(r.out, actual) || strings.Contains(r.out, strconv.Quote(actual)) {
							t.Fatalf("%v: missing independent ID %s: %s", args, actual, r.out)
						}
						if plain {
							found := false
							for _, line := range strings.Split(r.out, "\n") {
								for _, cell := range strings.Split(line, "\t") {
									if cell == actual {
										found = true
									}
								}
							}
							if !found {
								t.Fatalf("%v: no separate ID column for %s: %s", args, actual, r.out)
							}
						}
					}
				}
				r := h.run("approvals", "show", id, "--json")
				var got struct {
					Requester struct {
						Leaf, Root, App string
						LeafName        string `json:"leaf_name"`
					}
				}
				if r.code != 0 || json.Unmarshal([]byte(r.out), &got) != nil || got.Requester.Leaf != a.Requester.Leaf || got.Requester.LeafName != name {
					t.Fatalf("JSON changed: %d %s", r.code, r.out)
				}
			}
		})
	}
}
