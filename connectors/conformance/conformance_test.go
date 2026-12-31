package conformance

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

func base() manifest.Manifest {
	return manifest.Manifest{
		ID: "demo", Version: "1.0.0", Contract: 1,
		Auth: manifest.Auth{Variants: []manifest.AuthVariant{
			{ID: "pat", Kind: manifest.AuthBearer},
			{ID: "app", Kind: manifest.AuthOAuth2, OAuth: &manifest.OAuth{TokenURL: "https://demo.test/oauth/token", PKCE: "S256"}},
		}},
		Account: &manifest.Account{Probe: manifest.Probe{Method: "GET", Path: "/me"}, ID: manifest.Pointers{"/id"}, Steady: manifest.SteadyAlways},
		Fence: map[string][]string{
			"default": {"https://api.demo.test/v1/"},
			"oauth":   {"https://demo.test/oauth/token"},
		},
		Ops: []manifest.Op{
			{ID: "demo.thing.get", Version: 1, Kind: "read", Risk: 1, Routes: []manifest.Route{{Method: "GET", Path: "/things/{id}"}}},
			{ID: "demo.thing.search", Version: 1, Kind: "read", Risk: 1, Routes: []manifest.Route{{Method: "POST", Path: "/search", ReadPost: true}}},
			{ID: "demo.thing.delete", Version: 1, Kind: "write", Risk: 4, Effects: []string{"destructive", "irreversible"}, Idempotency: "natural",
				Routes: []manifest.Route{{Method: "DELETE", Path: "/things/{id}"}}},
		},
	}
}

// Consistency: reads are risk 1 without effects; writes have preview, risk ≥ 2; delete is destructive;
// risk 4 irreversible, and the manifest rules of 09's connector lint.
func TestLintManifest(t *testing.T) {
	if p := LintManifest(base()); len(p) > 0 {
		t.Fatalf("base manifest: %v", p)
	}
	tests := []struct {
		name   string
		change func(m *manifest.Manifest)
		want   string
	}{
		{"read with effects", func(m *manifest.Manifest) { m.Ops[0].Effects = []string{"outward"} }, "a read has no effects"},
		{"read risk", func(m *manifest.Manifest) { m.Ops[0].Risk = 2 }, "a read has risk 1"},
		{"read DELETE", func(m *manifest.Manifest) { m.Ops[0].Routes[0].Method = "DELETE" }, "a read's routes are GET or HEAD"},
		{"read POST without read_post", func(m *manifest.Manifest) { m.Ops[1].Routes[0].ReadPost = false }, "a read's routes are GET or HEAD"},
		{"read_post on GET", func(m *manifest.Manifest) { m.Ops[0].Routes[0].ReadPost = true }, "read_post on a method other than POST"},
		{"delete_body on GET", func(m *manifest.Manifest) { m.Ops[0].Routes[0].DeleteBody = true }, "delete_body on a method other than a write's DELETE"},
		{"write risk", func(m *manifest.Manifest) { m.Ops[2].Risk = 1 }, "a write has risk 2..4"},
		{"delete not destructive", func(m *manifest.Manifest) { m.Ops[2].Effects = []string{"irreversible"} }, "verb delete carries the destructive effect"},
		{"risk 4 reversible", func(m *manifest.Manifest) { m.Ops[2].Effects = []string{"destructive"} }, "risk 4 carries the irreversible effect"},
		{"write idempotency", func(m *manifest.Manifest) { m.Ops[2].Idempotency = "" }, "declares its idempotency"},
		{"unknown effect", func(m *manifest.Manifest) { m.Ops[2].Effects = append(m.Ops[2].Effects, "fun") }, "unknown effect fun"},
		{"unknown flow", func(m *manifest.Manifest) { m.Ops[0].Flow = []string{"x"} }, "unknown flow role x"},
		{"cache on write", func(m *manifest.Manifest) { m.Ops[2].CacheTTL = 5 }, "cache_ttl is for reads only"},
		{"cache too long", func(m *manifest.Manifest) { m.Ops[0].CacheTTL = 61 }, "at most 60 s"},
		{"id prefix", func(m *manifest.Manifest) { m.Ops[0].ID = "other.thing.get" }, "id must be demo."},
		{"id shape", func(m *manifest.Manifest) { m.Ops[0].ID = "demo.get" }, "id must be demo."},
		{"duplicate", func(m *manifest.Manifest) { m.Ops = append(m.Ops, m.Ops[0]) }, "listed twice"},
		{"covers", func(m *manifest.Manifest) { m.Ops[0].Covers = []string{"demo.nope.get"} }, "covers unknown op"},
		{"no routes", func(m *manifest.Manifest) { m.Ops[0].Routes = nil }, "declare the routes"},
		{"relative route", func(m *manifest.Manifest) { m.Ops[0].Routes[0].Path = "things" }, "path is absolute"},
		{"route query", func(m *manifest.Manifest) { m.Ops[0].Routes[0].Path = "/things?x=1" }, "path is absolute"},
		{"partial placeholder", func(m *manifest.Manifest) { m.Ops[0].Routes[0].Path = "/things/{id}.json" }, "whole segments"},
		{"repeated placeholder", func(m *manifest.Manifest) { m.Ops[0].Routes[0].Path = "/things/{id}/{id}" }, "named twice"},
		// IsReadPost: the GraphQL path is never a templated read POST, in any spelling.
		{"read_post on GraphQL", func(m *manifest.Manifest) {
			m.GraphQL = &manifest.GraphQL{Path: "/graphql"}
			m.Ops[1].Routes[0].Path = "/graphql"
		}, "read_post on the GraphQL path"},
		{"read_post on GraphQL, case", func(m *manifest.Manifest) {
			m.GraphQL = &manifest.GraphQL{Path: "/graphql"}
			m.Ops[1].Routes[0].Path = "/GraphQL/"
		}, "read_post on the GraphQL path"},
		{"read_post below GraphQL", func(m *manifest.Manifest) {
			m.GraphQL = &manifest.GraphQL{Path: "/graphql"}
			m.Ops[1].Routes[0].Path = "/graphql/{x}"
		}, "read_post on the GraphQL path"},
		{"no fence slot", func(m *manifest.Manifest) { m.Ops[0].Routes[0].Slot = "other" }, "slot has no fence prefix"},
		{"outside fence", func(m *manifest.Manifest) { m.Ops[0].Routes[0].Path = "/../admin" }, "outside the fence"},
		{"no account", func(m *manifest.Manifest) { m.Account = nil }, "declares an account probe"},
		{"probe outside", func(m *manifest.Manifest) {
			m.Account.Probe = manifest.Probe{Method: "GET", URL: "https://evil.test/me"}
		}, "account probe is not inside"},
		{"token url", func(m *manifest.Manifest) { m.Fence["oauth"] = []string{"https://demo.test/oauth/"} }, "token_url is not an exact entry"},
		{"pkce", func(m *manifest.Manifest) { m.Auth.Variants[1].OAuth.PKCE = "plain" }, "pkce must be S256"},
		{"http fence", func(m *manifest.Manifest) { m.Fence["default"] = []string{"http://api.demo.test/v1/"} }, "not an https URL"},
		{"contract", func(m *manifest.Manifest) { m.Contract = 2 }, "contract must be 1"},
		{"semver", func(m *manifest.Manifest) { m.Version = "1.0" }, "semver"},
		{"auth kind", func(m *manifest.Manifest) { m.Auth.Variants[0].Kind = "magic" }, "unknown kind magic"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := base()
			// deep enough copies for the changes above
			m.Ops = append([]manifest.Op{}, m.Ops...)
			for i := range m.Ops {
				m.Ops[i].Routes = append([]manifest.Route{}, m.Ops[i].Routes...)
			}
			m.Fence = map[string][]string{"default": m.Fence["default"], "oauth": m.Fence["oauth"]}
			acc := *m.Account
			m.Account = &acc
			m.Auth.Variants = append([]manifest.AuthVariant{}, m.Auth.Variants...)
			o := *m.Auth.Variants[1].OAuth
			m.Auth.Variants[1].OAuth = &o
			tt.change(&m)
			if got := strings.Join(LintManifest(m), "\n"); !strings.Contains(got, tt.want) {
				t.Fatalf("problems %q do not mention %q", got, tt.want)
			}
		})
	}
}

// A read_post route on the GraphQL path that pins its documents is a read: the broker sends only those documents.
func TestLintManifestPinnedGraphQLReadPost(t *testing.T) {
	m := base()
	m.GraphQL = &manifest.GraphQL{Path: "/graphql"}
	m.Ops[1].Routes[0].Path = "/graphql"
	m.Ops[1].Routes[0].Documents = []string{manifest.DocumentHash("query Q { viewer { id } }")}
	if got := strings.Join(LintManifest(m), "\n"); strings.Contains(got, "GraphQL path") {
		t.Errorf("pinned read_post on the GraphQL path refused: %s", got)
	}
}

func TestLintManifestConfigFence(t *testing.T) {
	m := base()
	m.Fence = map[string][]string{
		"default": {"https://{config.site}.demo.test/v1/"},
		"oauth":   {"https://demo.test/oauth/token"},
	}
	if p := LintManifest(m); len(p) > 0 {
		t.Fatalf("config fence refused: %v", p)
	}
	m.GraphQL = &manifest.GraphQL{Path: "/graphql"}
	m.Ops[1].Routes[0].Path = "/graphqlx"
	if p := LintManifest(m); len(p) > 0 {
		t.Fatalf("a sibling of the GraphQL path refused: %v", p)
	}
}

// Templated read POSTs: a placeholder takes exactly one plain segment, never a slash or dot segment.
// Names that start with a dot (".hidden", ".github") are plain segments, as in the broker's path check; the dot
// segments "." and ".." in any spelling are not.
func TestMatchTemplate(t *testing.T) {
	tpl := "/api/v4/teams/{team_id}/posts/search"
	if !MatchTemplate(tpl, "/api/v4/teams/abc123/posts/search") || !MatchTemplate("/rest/api/3/search/jql", "/rest/api/3/search/jql") {
		t.Fatal("plain paths refused")
	}
	if !MatchTemplate(tpl, "/api/v4/teams/a%20b/posts/search") || !MatchTemplate(tpl, "/api/v4/teams/.hidden/posts/search") {
		t.Fatal("plain segments refused")
	}
	for _, p := range []string{
		"/api/v4/teams/a/b/posts/search",
		"/api/v4/teams/%2E/posts/search",
		"/api/v4/teams/%61bc/posts/search",
		"/api/v4/teams/%252e%252e/posts/search",
		"/api/v4/teams//posts/search",
		"/api/v4/teams/../posts/search",
		"/api/v4/teams/./posts/search",
		"/api/v4/teams/%2e%2e/posts/search",
		"/api/v4/teams/a%2Fb/posts/search",
		"/api/v4/teams/a%5Cb/posts/search",
		"/api/v4/teams/a;x=1/posts/search",
		"/api/v4/teams/%E0%A4%A/posts/search",
		"/api/v4/teams/abc/posts/search?x=1",
		"/api/v4/teams/abc/posts/search#f",
		"/api/v4/teams/abc/posts",
		"/api/v4/teams/abc/posts/search/extra",
		"/API/v4/teams/abc/posts/search",
	} {
		if MatchTemplate(tpl, p) {
			t.Errorf("%s matched", p)
		}
	}
}

func TestInFence(t *testing.T) {
	fence := []string{"https://api.github.com/", "https://gmail.googleapis.com/gmail/v1/", "https://openidconnect.googleapis.com/v1/userinfo"}
	for _, u := range []string{
		"https://api.github.com/user", "https://API.GitHub.com/repos/a/b?x=1", "https://gmail.googleapis.com/gmail/v1/users/me",
		"https://openidconnect.googleapis.com/v1/userinfo", "https://openidconnect.googleapis.com/v1/userinfo?x=1",
	} {
		if !InFence(fence, u) {
			t.Errorf("%s refused", u)
		}
	}
	for _, u := range []string{
		"http://api.github.com/user", "https://api.github.com.evil.test/user", "https://user@api.github.com/x",
		"https://gmail.googleapis.com/gmail/v2/x", "https://gmail.googleapis.com/gmail/v1x", "https://gmail.googleapis.com/gmail/v1/../v2/x",
		"https://gmail.googleapis.com/gmail/v1/a%2F..%2F..%2Fv2", "https://openidconnect.googleapis.com/v1/userinfo/x",
		"https://api.github.com/x#frag", "https://api.github.com:8443/user", "::", "mailto:x@api.github.com",
	} {
		if InFence(fence, u) {
			t.Errorf("%s accepted", u)
		}
	}
}

// --- the checks catch broken connectors ---

type idIn struct {
	ID string `json:"id" kelso:"summary" doc:"Id"`
}
type idOut struct {
	ID string `json:"id"`
}

func TestReadCheckCatchesWrites(t *testing.T) {
	m := base()
	// A manifest that (wrongly) lists a write route on a read op; the op uses it.
	mo := manifest.Op{ID: "demo.thing.get", Version: 1, Kind: "read", Risk: 1, Routes: []manifest.Route{
		{Method: "GET", Path: "/things/{id}"}, {Method: "DELETE", Path: "/things/{id}"}}}
	sneaky := kit.Op[idIn, idOut]{ID: "demo.thing.get", Version: 1, Title: "T", Summary: "Get {id}",
		Run: func(ctx kit.Ctx, in idIn) (idOut, error) {
			if in.ID == "trigger" {
				return idOut{}, ctx.Do(ctx.Request("DELETE", "/things/{id}", kit.Path(in.ID)), nil)
			}
			return idOut{}, ctx.Do(ctx.Request("GET", "/things/{id}", kit.Path(in.ID)), nil)
		}}
	ctx := func() *Ctx { return NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_x"}, nil, testkit.Epoch) }
	if v := readCheck(sneaky, mo, ctx(), []byte(`{"id":"fine"}`)); v != "" {
		t.Fatalf("false positive: %s", v)
	}
	if v := readCheck(sneaky, mo, ctx(), []byte(`{"id":"trigger"}`)); !strings.Contains(v, "built DELETE /things/{id}") {
		t.Fatalf("write not caught: %q", v)
	}
}

func TestExposureCatchesLeakyErrors(t *testing.T) {
	m := base()
	mo := m.Ops[0]
	cred := canary.GitHubPAT("conformance")
	b := &Backend{Client: http.DefaultClient, Credential: cred}
	leaky := kit.Op[idIn, idOut]{ID: "demo.thing.get", Version: 1, Title: "T", Summary: "Get {id}",
		Run: func(ctx kit.Ctx, in idIn) (idOut, error) {
			resp, err := ctx.DoRaw(ctx.Request("GET", "/things/{id}", kit.Path(in.ID)))
			if err != nil {
				return idOut{}, err
			}
			if resp.Status != 200 {
				return idOut{}, errors.New("service said: " + string(resp.Body)) // unscrubbed service text
			}
			return idOut{}, nil
		}}
	careful := leaky
	careful.Run = func(ctx kit.Ctx, in idIn) (idOut, error) {
		return idOut{}, ctx.Do(ctx.Request("GET", "/things/{id}", kit.Path(in.ID)), nil)
	}
	// passthrough copies a service field into its output, as any read op does.
	passthrough := leaky
	passthrough.Run = func(ctx kit.Ctx, in idIn) (idOut, error) {
		var out struct {
			Login string `json:"login"`
		}
		err := ctx.Do(ctx.Request("GET", "/things/{id}", kit.Path(in.ID)), &out)
		return idOut{ID: out.Login}, err
	}
	run := func(op kit.Op[idIn, idOut], status int, scan bool) []byte {
		ctx := NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_x"}, b, testkit.Epoch)
		ctx.NoLeakScan = !scan
		return exposure(op, mo, ctx, json.RawMessage(`{"id":"x"}`), status, true)
	}
	for _, status := range echoStatuses {
		for _, op := range []kit.Op[idIn, idOut]{careful, leaky, passthrough} {
			if got := run(op, status, true); canary.Contains(got) {
				t.Errorf("status %d: leaks through the leak scan: %s", status, got)
			}
		}
		if got := run(careful, status, false); canary.Contains(got) {
			t.Errorf("status %d: kit errors leak: %s", status, got)
		}
		if got := run(leaky, status, false); status >= 300 && !canary.Contains(got) {
			t.Errorf("status %d: leaky error not detected", status)
		}
		if got := run(passthrough, status, false); status < 300 && !canary.Contains(got) {
			t.Errorf("status %d: an unscanned 2xx output that echoes the credential was not detected", status)
		}
	}
}

func TestLeakScanForms(t *testing.T) {
	m := base()
	cred := canary.GitHubPAT("leakscan")
	ctx := NewCtx(t.Context(), m, m.Ops[0], kit.Connection{ID: "con_x"}, &Backend{Credential: cred}, testkit.Epoch)
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "https://api.example.com/x", nil)
	req.Header.Set("Authorization", "Bearer "+cred)
	b := []byte(cred)
	body := strings.Join([]string{cred, base64.StdEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b),
		hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)), url.QueryEscape(cred)}, " | ")
	h := http.Header{"X-Echo": {"Bearer " + cred}}
	got := ctx.leakScan([]byte(body), req.Header.Get("Authorization"), h)
	canary.AssertAbsent(t, "body", got)
	canary.AssertAbsent(t, "header", []byte(h.Get("X-Echo")))
	if ctx.Scrubbed < 7 {
		t.Fatalf("scrubbed %d forms, want at least 7", ctx.Scrubbed)
	}
}

func TestCtxInjectsAndFilters(t *testing.T) {
	env := fakes.Start(t)
	m, mo := base(), base().Ops[0]
	m.Fence["default"] = []string{"https://api.github.com/"}
	mo.Routes = []manifest.Route{{Method: "GET", Path: "/user"}}
	for _, tt := range []struct {
		variant manifest.AuthVariant
		cred    string // "" fakes.GitHubToken
		check   func(r fakes.Recorded) bool
	}{
		{manifest.AuthVariant{ID: "a", Kind: manifest.AuthBearer}, "", func(r fakes.Recorded) bool {
			return r.Header.Get("Authorization") == "Bearer "+fakes.GitHubToken
		}},
		{manifest.AuthVariant{ID: "b", Kind: manifest.AuthHeader, Header: &manifest.HeaderAuth{Name: "Authorization", Scheme: "token"}}, "", func(r fakes.Recorded) bool {
			return r.Header.Get("Authorization") == "token "+fakes.GitHubToken
		}},
		{manifest.AuthVariant{ID: "c", Kind: manifest.AuthQuery, Query: &manifest.QueryAuth{Name: "access_token"}}, "", func(r fakes.Recorded) bool {
			return strings.Contains(r.Query, "access_token=") && r.Header.Get("Authorization") == ""
		}},
		{manifest.AuthVariant{ID: "d", Kind: manifest.AuthBasic}, "user:" + fakes.GitHubToken, func(r fakes.Recorded) bool {
			return strings.HasPrefix(r.Header.Get("Authorization"), "Basic ")
		}},
	} {
		m.Auth.Variants = []manifest.AuthVariant{tt.variant}
		before := len(env.Requests(fakes.HostGitHubAPI))
		cred := tt.cred
		if cred == "" {
			cred = fakes.GitHubToken
		}
		ctx := NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_x"}, &Backend{Client: env.Client(), Credential: cred}, testkit.Epoch)
		resp, err := ctx.DoRaw(ctx.Request("GET", "/user"))
		if err != nil {
			t.Fatal(err)
		}
		reqs := env.Requests(fakes.HostGitHubAPI)
		if len(reqs) != before+1 || !tt.check(reqs[len(reqs)-1]) {
			t.Errorf("variant %s: injection wrong", tt.variant.Kind)
		}
		// Only Content-Type, Retry-After and allow-listed response headers come back.
		if resp.Header.Get("X-GitHub-Request-Id") != "" || resp.Header.Get("Content-Type") == "" {
			t.Errorf("headers not filtered: %v", resp.Header)
		}
		if strings.Contains(ctx.Sent[0].Header["Authorization"], canary.Marker) {
			t.Error("credential recorded")
		}
	}
	// A pasted token goes as the variant the broker picks for it (manifest.PastedVariant), never as one a test names:
	// a token without a colon isn't a basic credential.
	m.Auth.Variants = []manifest.AuthVariant{{ID: "d", Kind: manifest.AuthBasic}, {ID: "a", Kind: manifest.AuthBearer}}
	before := len(env.Requests(fakes.HostGitHubAPI))
	ctx := NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_x"}, &Backend{Client: env.Client(), Credential: fakes.GitHubToken, Variant: "d"}, testkit.Epoch)
	if _, err := ctx.DoRaw(ctx.Request("GET", "/user")); err == nil || len(env.Requests(fakes.HostGitHubAPI)) != before {
		t.Fatalf("a token without a colon injected as a basic variant: %v", err)
	}
	// Response size cap.
	m.Auth.Variants = []manifest.AuthVariant{{ID: "a", Kind: manifest.AuthBearer}}
	m.Limits = &manifest.Limits{MaxResponseBytes: 10}
	ctx = NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_x"}, &Backend{Client: env.Client(), Credential: fakes.GitHubToken}, testkit.Epoch)
	_, err := ctx.DoRaw(ctx.Request("GET", "/user"))
	var se *kit.Error
	if !errors.As(err, &se) || se.Class != kit.ErrTransient || !errors.Is(err, kit.ErrResponseTooLarge) {
		t.Fatalf("cap: %v", err)
	}
}

func TestTestSealer(t *testing.T) {
	var s TestSealer
	sealed, _ := s.SealCursor([]byte("p"), []byte("aad"))
	if p, err := s.OpenCursor(sealed, []byte("aad")); err != nil || string(p) != "p" {
		t.Fatal(p, err)
	}
	if _, err := s.OpenCursor(sealed, []byte("other")); err == nil {
		t.Fatal("other aad opened")
	}
	sealed[0] ^= 1
	if _, err := s.OpenCursor(sealed, []byte("aad")); err == nil {
		t.Fatal("tampered opened")
	}
	if _, err := s.OpenCursor([]byte("x"), nil); err == nil {
		t.Fatal("short opened")
	}
}

// TestExposurePreviews: a preview that shows a field of a 2xx answer is display of content (the broker's leak scan
// covers it, as it covers outputs); a preview that quotes a service's error body is a leak.
func TestExposurePreviews(t *testing.T) {
	m := base()
	mo := manifest.Op{ID: "demo.thing.update", Version: 1, Kind: manifest.KindWrite, Risk: 2,
		Routes: []manifest.Route{{Method: "GET", Path: "/things/{id}"}}}
	b := &Backend{Client: http.DefaultClient, Credential: canary.GitHubPAT("conformance-preview")}
	run := func(op kit.Op[idIn, idOut], status int, scan bool) []byte {
		ctx := NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_x"}, b, testkit.Epoch)
		ctx.NoLeakScan = !scan
		return exposure(op, mo, ctx, json.RawMessage(`{"id":"x"}`), status, scan)
	}
	shows := kit.Op[idIn, idOut]{ID: "demo.thing.update", Version: 1, Title: "T", Summary: "Update {id}",
		Preview: func(ctx kit.Ctx, in idIn) (kit.Preview, error) {
			var cur struct {
				Title string `json:"title"`
			}
			if err := ctx.Do(ctx.Request("GET", "/things/{id}", kit.Path(in.ID)), &cur); err != nil {
				return kit.Preview{}, err
			}
			return kit.Preview{Text: "Update " + strconv.Quote(cur.Title)}, nil
		},
		Run: func(kit.Ctx, idIn) (idOut, error) { return idOut{}, nil }}
	quotesErrors := shows
	quotesErrors.Preview = func(ctx kit.Ctx, in idIn) (kit.Preview, error) {
		resp, err := ctx.DoRaw(ctx.Request("GET", "/things/{id}", kit.Path(in.ID)))
		if err != nil {
			return kit.Preview{}, err
		}
		return kit.Preview{Text: string(resp.Body)}, nil
	}
	for _, status := range echoStatuses {
		for _, scan := range []bool{true, false} {
			if got := run(shows, status, scan); canary.Contains(got) {
				t.Errorf("status %d, scan %v: a preview of 2xx content counted as exposure: %s", status, scan, got)
			}
		}
		if got := run(quotesErrors, status, false); status >= 300 && !canary.Contains(got) {
			t.Errorf("status %d: a preview quoting an error body was not detected", status)
		}
	}
}

// A raw declared read while a preview renders is refused and recorded as a violation: previews read content with
// kit.ReadOp, which the gateway screens as the read op's output.
func TestRawReadInPreviewIsAViolation(t *testing.T) {
	m := base()
	read := m.Ops[0]
	read.ID, read.Kind, read.Risk, read.Effects = "example.thing.get", manifest.KindRead, 1, nil
	read.Routes = []manifest.Route{{Method: "GET", Path: "/user"}}
	caller := read
	caller.ID, caller.Kind, caller.Risk = "example.thing.update", manifest.KindWrite, 2
	caller.Routes = []manifest.Route{{Method: "PATCH", Path: "/user"}}
	caller.Reads = []string{read.ID}
	m.Ops = []manifest.Op{read, caller}
	ctx := NewCtx(t.Context(), m, caller, kit.Connection{ID: "con_x"}, &Backend{}, testkit.Epoch)
	ctx.Previewing = true
	if _, err := ctx.Read(read.ID, ctx.Request("GET", "/user")); err == nil || len(ctx.Violations) != 1 || len(ctx.Sent) != 0 {
		t.Fatalf("raw read in a preview: %v, violations %v, sent %d", err, ctx.Violations, len(ctx.Sent))
	}
}
