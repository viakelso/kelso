package fakes

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func readBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	_ = r.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(b) > maxBody {
		return nil, io.ErrShortBuffer
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	return b, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// bearer returns the credential of an "Authorization: Bearer <t>" header; GitHub also accepts "token <t>".
func bearer(r *http.Request, schemes ...string) string {
	h := r.Header.Get("Authorization")
	if len(schemes) == 0 {
		schemes = []string{"Bearer"}
	}
	for _, s := range schemes {
		if len(h) > len(s)+1 && strings.EqualFold(h[:len(s)], s) && h[len(s)] == ' ' {
			return strings.TrimSpace(h[len(s)+1:])
		}
	}
	return ""
}

// params merges the query, a form body and a JSON object body (Slack accepts all three).
func params(r *http.Request) url.Values {
	v := url.Values{}
	for k, vs := range r.URL.Query() {
		v[k] = vs
	}
	ct := r.Header.Get("Content-Type")
	body, _ := readBody(r)
	switch {
	case strings.HasPrefix(ct, "application/x-www-form-urlencoded"):
		if f, err := url.ParseQuery(string(body)); err == nil {
			for k, vs := range f {
				v[k] = vs
			}
		}
	case strings.HasPrefix(ct, "application/json"):
		var m map[string]any
		if json.Unmarshal(body, &m) == nil {
			for k, x := range m {
				switch x := x.(type) {
				case string:
					v.Set(k, x)
				default:
					b, _ := json.Marshal(x)
					v.Set(k, string(b))
				}
			}
		}
	}
	return v
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hasAll(have []string, want ...string) bool {
	for _, w := range want {
		found := false
		for _, h := range have {
			if h == w {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func hasAny(have []string, want ...string) bool {
	for _, w := range want {
		if hasAll(have, w) {
			return true
		}
	}
	return false
}
