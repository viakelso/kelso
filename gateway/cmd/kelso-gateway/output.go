package main

import (
	"encoding/json"
	"io"
)

// printJSON writes v as one line of JSON for scripts (the installer reads init's and admin's with --json). HTML
// characters stay as they are: the values are commands and URLs a script passes on.
func printJSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	return e.Encode(v)
}
