// Command manifestgen converts connector manifests from YAML to canonical JSON (run by `make generate`).
//
// For every <dir>/<id>/v<major>.yaml (and setup guide, <dir>/<id>/setup.yaml) it writes the .json next to it
// (<dir>/<id>/v<major>.json, setup.json): the same document as JSON with sorted keys,
// two-space indentation and a trailing newline. The broker and the gateway embed only the JSON, so no YAML parser
// is linked into the broker (17 Module boundaries). Usage: manifestgen <dir>.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: manifestgen <dir>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "manifestgen:", err)
		os.Exit(1)
	}
}

func run(dir string) error {
	srcs, err := filepath.Glob(filepath.Join(dir, "*", "v*.yaml"))
	if err != nil {
		return err
	}
	guides, err := filepath.Glob(filepath.Join(dir, "*", "setup.yaml"))
	if err != nil {
		return err
	}
	srcs = append(srcs, guides...)
	for _, src := range srcs {
		b, err := os.ReadFile(src) //nolint:gosec // paths come from the repository tree
		if err != nil {
			return err
		}
		out, err := Convert(b)
		if err != nil {
			return fmt.Errorf("%s: %w", src, err)
		}
		dst := strings.TrimSuffix(src, ".yaml") + ".json"
		if err := os.WriteFile(dst, out, 0o644); err != nil { //nolint:gosec // generated source file
			return err
		}
	}
	return nil
}

// Convert turns one YAML document into canonical JSON.
func Convert(src []byte) ([]byte, error) {
	var doc any
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	norm, err := normalise(doc)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(norm); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// normalise converts YAML maps to map[string]any so encoding/json can sort and encode them.
func normalise(v any) (any, error) {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			n, err := normalise(val)
			if err != nil {
				return nil, err
			}
			out[k] = n
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("non-string key %v", k)
			}
			n, err := normalise(val)
			if err != nil {
				return nil, err
			}
			out[ks] = n
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			n, err := normalise(val)
			if err != nil {
				return nil, err
			}
			out[i] = n
		}
		return out, nil
	default:
		return v, nil
	}
}
