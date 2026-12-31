package policy

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
)

// File downloads in policy (25 Policy).

// download makes d a download of a file with the given delivery, declared type and size (-1 unknown).
func download(deliver, typ string, size int64) func(*core.Descriptor) {
	return func(d *core.Descriptor) {
		d.Op = &core.OpRef{ID: "slack.file.download", Version: 1, Kind: "read", Risk: 1, Effects: []string{},
			Wire: "multi", Transfer: "download"}
		conn("slack")(d)
		d.Connection.Connector = "slack"
		class := FileClassOf(FileFamily(typ))
		f := &core.FileDescriptor{Deliver: deliver, Class: class, Type: typ}
		if size >= 0 {
			f.Size = &size
		}
		d.File = f
	}
}

func TestFilesMatchers(t *testing.T) {
	p := mustPolicy(t, `
version: 1
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
  - { id: downloads-metadata, match: { op: { transfer: [download] }, file: { deliver: [metadata] } }, outcome: allow }
  - { id: content-asks, match: { connection: [slack], op: { transfer: [download] }, file: { deliver: [inline, handle] } }, outcome: ask }
`)
	tests := []struct {
		name  string
		d     core.Descriptor
		want  core.Outcome
		rules []string
	}{
		{"an ordinary read", desc(), core.OutcomeAllow, []string{"reads"}},
		{"metadata", desc(download("metadata", "application/pdf", 10)), core.OutcomeAllow, []string{"downloads-metadata", "reads"}},
		{"handle asks", desc(download("handle", "text/plain", 10)), core.OutcomeAsk, []string{"content-asks"}},
		{"inline asks", desc(download("inline", "text/plain", 10)), core.OutcomeAsk, []string{"content-asks"}},
		{"a read with a file descriptor but no transfer", desc(func(d *core.Descriptor) {
			d.File = &core.FileDescriptor{Deliver: "metadata"}
		}), core.OutcomeAllow, []string{"reads"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := decide(p, tc.d)
			slices.Sort(got.Rules)
			if got.Outcome != tc.want || !slices.Equal(got.Rules, tc.rules) {
				t.Fatalf("got %s %v, want %s %v (reasons %v)", got.Outcome, got.Rules, tc.want, tc.rules, got.Reasons)
			}
		})
	}
}

func TestFilesGate(t *testing.T) {
	const base = `
version: 1
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
`
	tests := []struct {
		name     string
		doc      string
		d        core.Descriptor
		want     core.Outcome
		code     problem.Code
		rule     string
		explains bool
	}{
		{"text allowed by default", base, desc(download("handle", "text/plain", 10)), core.OutcomeAllow, "", "reads", false},
		{"pdf allowed by default", base, desc(download("handle", "application/pdf", 10)), core.OutcomeAllow, "", "reads", false},
		{"metadata ignores the files section", base + "files: { binary: deny }\n",
			desc(download("metadata", "application/zip", 10)), core.OutcomeAllow, "", "reads", false},
		{"an archive is refused before any byte", base, desc(download("handle", "application/zip", 10)),
			core.OutcomeDeny, problem.FileTypeRefused, RuleFilesTypes, true},
		{"an executable is refused", base, desc(download("inline", "application/x-msdownload", 10)),
			core.OutcomeDeny, problem.FileTypeRefused, RuleFilesTypes, true},
		{"html is active content, refused", base, desc(download("handle", "text/html", 10)),
			core.OutcomeDeny, problem.FileTypeRefused, RuleFilesTypes, true},
		{"an explicit type allows it", base + "files: { types: { allow: [text, application/zip] } }\n",
			desc(download("handle", "application/zip", 10)), core.OutcomeAllow, "", "reads", false},
		{"a family list without documents", base + "files: { types: { allow: [text] } }\n",
			desc(download("handle", "application/pdf", 10)), core.OutcomeDeny, problem.FileTypeRefused, RuleFilesTypes, true},
		{"an unknown declared type waits for the sniff", base, desc(download("handle", "", 10)),
			core.OutcomeAllow, "", "reads", false},
		{"size over max_bytes", base + "files: { max_bytes: 100 }\n", desc(download("handle", "text/plain", 101)),
			core.OutcomeDeny, problem.FileTooLarge, RuleFilesMaxBytes, true},
		{"size at max_bytes", base + "files: { max_bytes: 100 }\n", desc(download("handle", "text/plain", 100)),
			core.OutcomeAllow, "", "reads", false},
		{"unknown size passes max_bytes", base + "files: { max_bytes: 100 }\n", desc(download("handle", "text/plain", -1)),
			core.OutcomeAllow, "", "reads", false},
		{"binary ask holds a pdf", base + "files: { binary: ask }\n", desc(download("handle", "application/pdf", 10)),
			core.OutcomeAsk, "", RuleFilesBinary, true},
		{"binary ask holds an undeclared type", base + "files: { binary: ask }\n", desc(download("handle", "", 10)),
			core.OutcomeAsk, "", RuleFilesBinary, true},
		{"binary ask lets text through", base + "files: { binary: ask }\n", desc(download("handle", "text/csv", 10)),
			core.OutcomeAllow, "", "reads", false},
		{"binary deny", base + "files: { binary: deny }\n", desc(download("handle", "image/png", 10)),
			core.OutcomeDeny, problem.FileTypeRefused, RuleFilesBinary, true},
		{"the connection overrides the workspace", base + "files: { binary: deny }\nconnections:\n  slack: { shortcut: read-only, files: { binary: allow } }\n",
			desc(download("handle", "image/png", 10)), core.OutcomeAllow, "", "reads", false},
		{"a lock makes binary ask by default", base + "masking:\n  locks:\n    - { connection: slack, never_pass: [otp] }\n",
			desc(download("handle", "application/pdf", 10)), core.OutcomeAsk, "", RuleFilesBinary, true},
		{"a lock on another connection does not", base + "masking:\n  locks:\n    - { connection: mail, never_pass: [otp] }\n",
			desc(download("handle", "application/pdf", 10)), core.OutcomeAllow, "", "reads", false},
		{"a deny rule stays a policy deny", base + "  - { id: no-dl, match: { op: { transfer: [download] } }, outcome: deny }\nfiles: { binary: ask }\n",
			desc(download("handle", "application/pdf", 10)), core.OutcomeDeny, problem.PolicyDenied, "no-dl", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := mustPolicy(t, tc.doc)
			x := Evaluate(p, tc.d, core.DecisionContext{})
			got := x.Decision
			if got.Outcome != tc.want || !slices.Contains(got.Rules, tc.rule) {
				t.Fatalf("got %s %v, want %s %s (reasons %v)", got.Outcome, got.Rules, tc.want, tc.rule, got.Reasons)
			}
			if tc.code != "" && got.DenyCode != string(tc.code) {
				t.Fatalf("deny code %q, want %q", got.DenyCode, tc.code)
			}
			if tc.explains && len(x.Floor) == 0 {
				t.Fatal("the explanation does not say why")
			}
		})
	}
}

// An approved re-decision counts the files ask as approved, like any ask.
func TestFilesAskApproved(t *testing.T) {
	p := mustPolicy(t, "version: 1\nrules:\n  - { id: reads, match: { op: { kind: read } }, outcome: allow }\nfiles: { binary: ask }\n")
	got := Evaluate(p, desc(download("handle", "application/pdf", 10)), core.DecisionContext{Approved: true}).Decision
	if got.Outcome != core.OutcomeAllow {
		t.Fatalf("got %s", got.Outcome)
	}
}

func TestFilesSectionValidation(t *testing.T) {
	bad := map[string]string{
		"unknown family":       "files: { types: { allow: [movies] } }",
		"bad media type":       "files: { types: { allow: [\"text/\"] } }",
		"no allow":             "files: { types: {} }",
		"negative max":         "files: { max_bytes: -1 }",
		"max over the ceiling": "files: { max_bytes: 104857601 }",
		"bad binary":           "files: { binary: maybe }",
		"unknown key":          "files: { sizes: 1 }",
		"bad transfer":         "rules:\n  - { id: r, match: { op: { transfer: [uploads] } }, outcome: allow }",
		"bad deliver":          "rules:\n  - { id: r, match: { file: { deliver: [path] } }, outcome: allow }",
		"empty deliver":        "rules:\n  - { id: r, match: { file: { deliver: [] } }, outcome: allow }",
		"max_bytes zero":       "files: { max_bytes: 0 }",
		"bad connection files": "connections:\n  slack: { shortcut: read-only, files: { binary: x } }",
	}
	for name, src := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := documentNamed([]byte("version: 1\n" + src + "\n")); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	doc, err := documentNamed([]byte("version: 1\nfiles: { types: { allow: [Images, text, text, application/PDF] }, max_bytes: 1, binary: ask }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := doc.Files.Types.Allow; !slices.Equal(got, List{"application/pdf", "images", "text"}) {
		t.Fatalf("allow not normalised: %v", got)
	}
	empty, err := documentNamed([]byte("version: 1\nfiles: {}\n"))
	if err != nil || empty.Files != nil {
		t.Fatalf("an empty section must be dropped: %v %v", err, empty.Files)
	}
	plain, err := documentNamed([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	h1, _ := plain.Hash()
	h2, _ := empty.Hash()
	if h1 != h2 {
		t.Fatal("an empty files section changes the document hash")
	}
}

func TestFileFamily(t *testing.T) {
	tests := map[string]string{
		"": "", "application/octet-stream": "",
		"text/plain": FamilyText, "text/markdown": FamilyText, "text/x-go": FamilyText, "application/json": FamilyText,
		"application/ld+json": FamilyText, "application/xml": FamilyText,
		"application/pdf": FamilyDocuments,
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document": FamilyDocuments,
		"application/vnd.oasis.opendocument.text":                                 FamilyDocuments,
		"image/png": FamilyImages, "image/webp": FamilyImages, "image/tiff": FamilyOther,
		"application/zip": FamilyArchives, "application/gzip": FamilyArchives,
		"application/x-msdownload": FamilyExecutables, "application/x-sh": FamilyExecutables,
		"text/x-shellscript": FamilyExecutables,
		"text/html":          FamilyActive, "image/svg+xml": FamilyActive, "application/javascript": FamilyActive,
		"application/msword": FamilyOther,
	}
	for typ, want := range tests {
		if got := FileFamily(typ); got != want {
			t.Errorf("FileFamily(%q) = %q, want %q", typ, got, want)
		}
	}
	r := fileRules(nil, core.ConnectionRef{ID: conID("x"), Label: "x"})
	if r.Allows(FamilyOther, "image/tiff") || !r.Allows(FamilyImages, "image/png") || r.Binary != BinaryAllow {
		t.Fatal("defaults")
	}
}

func TestFilesWidening(t *testing.T) {
	parse := func(src string) *Document {
		t.Helper()
		d, err := documentNamed([]byte("version: 1\n" + src + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	mailID := string(conID("mail"))
	tests := []struct {
		name, prev, next string
		widens           bool
	}{
		{"unchanged", "files: { binary: ask }", "files: { binary: ask }", false},
		{"add a family", "", "files: { types: { allow: [text, documents, images, archives] } }", true},
		{"remove a family", "", "files: { types: { allow: [text] } }", false},
		{"explicit type", "files: { types: { allow: [text] } }", "files: { types: { allow: [text, image/png] } }", true},
		{"max smaller", "files: { max_bytes: 100 }", "files: { max_bytes: 50 }", false},
		{"max larger", "files: { max_bytes: 100 }", "files: { max_bytes: 200 }", true},
		{"max removed", "files: { max_bytes: 100 }", "", true},
		{"max added", "", "files: { max_bytes: 100 }", false},
		{"binary looser", "files: { binary: deny }", "files: { binary: ask }", true},
		{"binary stricter", "files: { binary: allow }", "files: { binary: deny }", false},
		{"connection override loosens", "files: { binary: ask }",
			"files: { binary: ask }\nconnections:\n  mail: { shortcut: read-only, files: { binary: allow } }", true},
		{"lock removed loosens the binary default", "masking:\n  locks:\n    - { connection: mail, never_pass: [otp] }\nconnections:\n  mail: { shortcut: read-only }",
			"connections:\n  mail: { shortcut: read-only }", true},
		// A lock naming a connection that has no connections section, or naming it by id.
		{"binary allow over a lock on a connection without a section",
			"masking:\n  locks:\n    - { connection: mail, never_pass: [otp] }",
			"masking:\n  locks:\n    - { connection: mail, never_pass: [otp] }\nfiles: { binary: allow }", true},
		{"binary allow over a lock naming the connection by id",
			"masking:\n  locks:\n    - { connection: " + mailID + ", never_pass: [otp] }\nconnections:\n  mail: { shortcut: read-only }",
			"masking:\n  locks:\n    - { connection: " + mailID + ", never_pass: [otp] }\nconnections:\n  mail: { shortcut: read-only, files: { binary: allow } }", true},
		{"binary ask kept over an id-named lock", "masking:\n  locks:\n    - { connection: " + mailID + ", never_pass: [otp] }",
			"masking:\n  locks:\n    - { connection: " + mailID + ", never_pass: [otp] }\nfiles: { binary: ask }", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := filesWideningReasons(parse(tc.prev), parse(tc.next))
			if (len(r) > 0) != tc.widens {
				t.Fatalf("reasons %v, want widening %v", r, tc.widens)
			}
			if tc.widens && !slices.ContainsFunc(WideningReasons(parse(tc.prev), parse(tc.next)), func(s string) bool {
				return strings.Contains(s, "files")
			}) {
				t.Fatal("WideningReasons does not include the files reason")
			}
		})
	}
	// A rule's file matcher is part of its matchers: narrowing it on an allow counts as a new rule.
	prev := parse("rules:\n  - { id: dl, match: { op: { transfer: [download] } }, outcome: allow }")
	next := parse("rules:\n  - { id: dl, match: { op: { transfer: [download] }, file: { deliver: [metadata] } }, outcome: allow }")
	if !IsWidening(prev, next) {
		t.Fatal("a changed file matcher must count as widening (conservative)")
	}
}

// upload makes d an upload of staged files of the given types, each of the given size.
func upload(size int64, types ...string) func(*core.Descriptor) {
	return func(d *core.Descriptor) {
		d.Op = &core.OpRef{ID: "slack.files.upload", Version: 1, Kind: "write", Risk: 2, Effects: []string{},
			Wire: "multi", Transfer: core.TransferUpload}
		conn("slack")(d)
		d.Connection.Connector = "slack"
		var facts []*core.StageFacts
		for _, t := range types {
			facts = append(facts, &core.StageFacts{Type: t, Size: size, Class: core.FileClass(FileClassOf(FileFamily(t)))})
		}
		total := size * int64(len(types))
		f := &core.FileDescriptor{Direction: core.FileUpload, Class: string(core.FileClassText), Size: &total,
			Type: facts[0].Type, Stage: facts[0], More: facts[1:]}
		if len(facts) > 1 {
			f.Type = ""
		}
		d.File = f
	}
}

// An upload of several files decides types and max_bytes for each file, not for the summary.
func TestFilesUploadEachFile(t *testing.T) {
	const base = "version: 1\nrules:\n  - { id: writes, match: { op: { kind: write } }, outcome: allow }\n"
	tests := []struct {
		name string
		doc  string
		d    core.Descriptor
		want core.Outcome
		rule string
	}{
		{"several allowed files", base, desc(upload(10, "application/pdf", "image/png", "text/plain")), core.OutcomeAllow, "writes"},
		{"one refused type among them", base, desc(upload(10, "image/png", "application/zip")), core.OutcomeDeny, RuleFilesTypes},
		{"each under max_bytes, together over it", base + "files: { max_bytes: 15 }\n", desc(upload(10, "image/png", "image/png")),
			core.OutcomeAllow, "writes"},
		{"one over max_bytes", base + "files: { max_bytes: 9 }\n", desc(upload(10, "image/png", "image/png")),
			core.OutcomeDeny, RuleFilesMaxBytes},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(mustPolicy(t, tc.doc), tc.d, core.DecisionContext{}).Decision
			if got.Outcome != tc.want || !slices.Contains(got.Rules, tc.rule) {
				t.Fatalf("got %s %v, want %s %s (reasons %v)", got.Outcome, got.Rules, tc.want, tc.rule, got.Reasons)
			}
		})
	}
}
