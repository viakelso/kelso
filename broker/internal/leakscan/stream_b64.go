package leakscan

// Secrets inside base64 file content (json_base64 file steps such as Gmail's attachments; 25 Streaming).
//
// A json_base64 file step returns the file as base64 text in a JSON string. A secret anywhere in the file appears
// in that text as the base64 of the secret at one of three alignments: the file offset of its first byte modulo 3
// decides which bits its first character shares with the byte before it. Forms already holds, for the standard and
// the URL alphabet, the stable core of the encoding at each alignment (base64Core); b64Forms adds the form JSON
// gives the standard alphabet when it escapes "/" as "\/". The three alignments are all looked for at once, so the
// scan needn't know where the file starts inside the JSON.

import (
	"bytes"
	"encoding/base64"
	"slices"
	"strings"
)

// b64Forms returns the base64 forms of every secret at the three alignments, with the JSON escape of "/" in the
// standard alphabet, each at least MinSecretLen long.
func b64Forms(secrets [][]byte) [][]byte {
	if len(secrets) > MaxSecrets {
		secrets = secrets[:MaxSecrets]
	}
	var out [][]byte
	for _, s := range secrets {
		if len(s) < MinSecretLen {
			continue
		}
		for k := range 3 {
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
				c := base64Core(enc, s, k)
				if len(c) < MinSecretLen {
					continue
				}
				out = append(out, []byte(c))
				if strings.Contains(c, "/") {
					out = append(out, []byte(strings.ReplaceAll(c, "/", `\/`)))
				}
			}
		}
	}
	return out
}

// B64Forms returns the forms a json_base64 scan adds to Forms for one secret (tests and tooling).
func B64Forms(secret []byte) [][]byte { return b64Forms([][]byte{secret}) }

func sortLongestFirst(forms [][]byte) [][]byte {
	slices.SortStableFunc(forms, func(a, b []byte) int {
		if d := len(b) - len(a); d != 0 {
			return d
		}
		return bytes.Compare(a, b)
	})
	return forms
}
