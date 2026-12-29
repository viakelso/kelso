package app

// Staged uploads (docs/design/25-files.md, The CLI): `kelso file stage <path>` stages a file and prints its
// facts; `key@=path` on an op's staged-file field (x-kelso stage) stages the file and passes its reference, and
// `key@=-` stages standard input under --file-name. Files are opened through the file-read rule (filegate) and
// streamed, never read whole; the stage's own cap applies, not the 4 MiB text limit.

import (
	"context"
	"io"
	"mime"
	"path/filepath"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// stageFlags are the flags of commands that stage a file.
var stageFlags = []argv.Flag{
	{Name: "file-name", Field: "_file_name", Kind: argv.String, Help: "the staged file's name, for @=- (standard input) or to rename a file (default: its base name, or stdin)"},
	{Name: "file-type", Field: "_file_type", Kind: argv.String, Help: "the staged file's declared media type (default: from the name's extension; kelso detects the type itself too)"},
}

// stageColumns are the columns of a stage on a terminal.
var stageColumns = []output.Column{{Header: "STAGE", Path: "stage"}, {Header: "NAME", Path: "name"},
	{Header: "SIZE", Path: "size"}, {Header: "TYPE", Path: "type"}, {Header: "SHA256", Path: "sha256"},
	{Header: "FINDINGS", Path: "findings"}}

func init() {
	register(&command{
		name:    "file stage",
		summary: "Stage a file for an upload op and print its stage id, size, SHA-256 and detected type",
		examples: []string{
			"kelso file stage ./report.pdf",
			"tar cz logs/ | kelso file stage - --file-name logs.tar.gz",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "path", Required: true}}, Flags: stageFlags},
		run: func(ctx context.Context, inv *invocation) error {
			st, err := inv.stageFile(ctx, "path", inv.str("path"))
			if err != nil {
				return err
			}
			return inv.print(stageView(st), stageColumns)
		},
	})
}

// stageView is what the CLI shows of a stage.
func stageView(st *api.Stage) map[string]any {
	v := map[string]any{"stage": st.Stage, "name": st.Name, "size": st.Size, "type": st.Type, "sha256": st.Sha256,
		"class": st.Class, "expires_at": st.ExpiresAt}
	if st.SniffedType != nil {
		v["sniffed_type"] = *st.SniffedType
	}
	if st.Findings != nil && len(*st.Findings) > 0 {
		var kinds []string
		for _, f := range *st.Findings {
			kinds = append(kinds, f.Kind)
		}
		v["findings"] = strings.Join(kinds, ",")
	}
	if st.Unscanned != nil {
		v["unscanned"] = string(*st.Unscanned)
	}
	return v
}

// stageItem is argv.Options.Stage for op commands: it stages the file and returns the field's value.
func (inv *invocation) stageItem(ctx context.Context) func(key, path string) (map[string]any, error) {
	return func(key, path string) (map[string]any, error) {
		st, err := inv.stageFile(ctx, key+"@=", path)
		if err != nil {
			return nil, err
		}
		inv.note("kelso: staged %s as %s (%d bytes, %s, sha256 %s)", st.Name, st.Stage, st.Size, st.Type, st.Sha256)
		return map[string]any{"stage": st.Stage}, nil
	}
}

// stageFile stages path ("-" for standard input) through the file-read rule.
func (inv *invocation) stageFile(ctx context.Context, by, path string) (*api.Stage, error) {
	name := inv.str("_file_name")
	var body io.Reader
	if path == "-" {
		r, err := inv.stdin.Stream(by + "-")
		if err != nil {
			return nil, err
		}
		if name == "" {
			name = "stdin"
		}
		body = r
	} else {
		g, err := inv.fileGate(ctx)
		if err != nil {
			return nil, err
		}
		f, err := g.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if name == "" {
			name = filepath.Base(path)
		}
		body = f
	}
	if strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		return nil, clierr.Usage("--file-name is a name, not a path")
	}
	ctype := inv.str("_file_type")
	if ctype == "" {
		ctype = mime.TypeByExtension(filepath.Ext(name))
	}
	s, err := inv.open()
	if err != nil {
		return nil, err
	}
	return s.client.Stages().Create(ctx, name, ctype, body)
}

// isUploadOp reports an op whose input has a staged-file field (x-kelso stage): an upload op.
func isUploadOp(op *api.CatalogOp) bool {
	if op == nil {
		return false
	}
	props, _ := op.InputSchema["properties"].(map[string]any)
	for _, p := range props {
		if m, ok := p.(map[string]any); ok && argv.StageField(m) {
			return true
		}
	}
	return false
}

// withStageFlags adds --file-name and --file-type to an upload op's command; an input field of the same name moves
// to --in-<name>, as reserved names do.
func withStageFlags(op *api.CatalogOp, spec argv.Spec) argv.Spec {
	if !isUploadOp(op) {
		return spec
	}
	for i, f := range spec.Flags {
		for _, d := range stageFlags {
			if f.Name == d.Name {
				spec.Flags[i].Name = "in-" + f.Name
			}
		}
	}
	spec.Flags = append(spec.Flags, stageFlags...)
	return spec
}

// stagePath stages a local file for `kelso mcp` (an agent's {"path": …}) through the file-read rule, named after the
// file.
func (inv *invocation) stagePath(ctx context.Context, s *session, path string) (*api.Stage, error) {
	g, err := inv.fileGate(ctx)
	if err != nil {
		return nil, err
	}
	f, err := g.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	name := filepath.Base(path)
	return s.client.Stages().Create(ctx, name, mime.TypeByExtension(filepath.Ext(name)), f)
}
