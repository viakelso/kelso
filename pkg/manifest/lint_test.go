package manifest

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func codes(fs []Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Code
	}
	return out
}

func TestLintClean(t *testing.T) {
	for _, name := range []string{"github", "jira"} {
		if fs := Lint(load(t, name)); len(fs) != 0 {
			t.Errorf("%s: %v", name, fs)
		}
	}
}

// One mutation per lint rule of 09 Manifest; each must produce its code.
func TestLintRules(t *testing.T) {
	op := func(m *Manifest, id string) *Op {
		for i := range m.Ops {
			if m.Ops[i].ID == id {
				return &m.Ops[i]
			}
		}
		t.Fatalf("no op %s", id)
		return nil
	}
	cases := []struct {
		code string
		mut  func(m *Manifest)
	}{
		{"id_invalid", func(m *Manifest) { m.ID = "GitHub" }},
		{"id_reserved", func(m *Manifest) { m.ID = "kelso" }},
		{"version_invalid", func(m *Manifest) { m.Version = "1.4" }},
		{"contract_unsupported", func(m *Manifest) { m.Contract = 2 }},
		{"op_id_prefix", func(m *Manifest) { op(m, "github.issue.get").ID = "gitlab.issue.get" }},
		{"op_id_invalid", func(m *Manifest) { op(m, "github.issue.get").ID = "github.get" }},
		{"op_duplicate", func(m *Manifest) { m.Ops = append(m.Ops, m.Ops[0]) }},
		{"op_read_risk", func(m *Manifest) { op(m, "github.issue.get").Risk = 2 }},
		{"op_read_effects", func(m *Manifest) { op(m, "github.issue.get").Effects = []string{EffectOutward} }},
		{"op_write_risk", func(m *Manifest) { op(m, "github.issue.comment.create").Risk = 1 }},
		{"op_write_idempotency", func(m *Manifest) { op(m, "github.issue.comment.create").Idempotency = "" }},
		{"op_verb_kind", func(m *Manifest) { op(m, "github.issue.comment.create").ID = "github.issue.zzz.get" }},
		{"op_delete_destructive", func(m *Manifest) {
			o := op(m, "github.repo.delete")
			o.Effects = []string{EffectIrreversible}
		}},
		{"op_risk4_irreversible", func(m *Manifest) { op(m, "github.repo.delete").Effects = []string{EffectDestructive} }},
		{"op_effects_unknown", func(m *Manifest) { op(m, "github.issue.comment.create").Effects = []string{"loud"} }},
		{"op_flow_unknown", func(m *Manifest) { op(m, "github.issue.get").Flow = []string{"secret"} }},
		{"op_risk_range", func(m *Manifest) { op(m, "github.issue.comment.create").Risk = 5 }},
		{"op_kind", func(m *Manifest) { op(m, "github.issue.get").Kind = "admin" }},
		{"op_routes_missing", func(m *Manifest) { op(m, "github.issue.get").Routes = nil }},
		{"route_method", func(m *Manifest) { op(m, "github.issue.comment.create").Routes[0].Method = "TRACE" }},
		{"route_read_method", func(m *Manifest) { op(m, "github.issue.get").Routes[0].Method = "POST" }},
		{"route_read_post", func(m *Manifest) { op(m, "github.issue.comment.create").Routes[0].ReadPost = true }},
		{"route_delete_body", func(m *Manifest) { op(m, "github.issue.comment.create").Routes[0].DeleteBody = true }},
		{"route_delete_body", func(m *Manifest) {
			r := &op(m, "github.issue.get").Routes[0]
			r.Method, r.DeleteBody = "DELETE", true
		}},
		{"route_path_invalid", func(m *Manifest) { op(m, "github.issue.get").Routes[0].Path = "/repos/{owner}/../x" }},
		{"route_outside_fence", func(m *Manifest) { m.Fence["default"] = []string{"https://api.github.com/user"} }},
		{"slot_unknown", func(m *Manifest) { op(m, "github.issue.get").Routes[0].Slot = "upload" }},
		{"route_outside_fence", func(m *Manifest) { op(m, "github.issue.get").Routes[0].Slot = "oauth" }},
		{"route_account", func(m *Manifest) { op(m, "github.repo.get").Routes[0].Account = "owner/id" }},
		{"op_covers_unknown", func(m *Manifest) { op(m, "github.issue.get").Covers = []string{"github.nothing.get"} }},
		{"op_covers_circle", func(m *Manifest) {
			op(m, "github.issue.get").Covers = []string{"github.issue.list"}
			op(m, "github.issue.list").Covers = []string{"github.repo.get"}
			op(m, "github.repo.get").Covers = []string{"github.issue.get"}
		}},
		{"op_answers_with_unknown", func(m *Manifest) {
			op(m, "github.issue.comment.create").AnswersWith = &AnswersWith{Op: "github.issue.comment.create", Keep: []string{"id"}}
		}},
		{"op_answers_with_read", func(m *Manifest) {
			op(m, "github.issue.get").AnswersWith = &AnswersWith{Op: "github.repo.get", Keep: []string{"id"}}
		}},
		{"op_answers_with_keep", func(m *Manifest) {
			op(m, "github.issue.comment.create").AnswersWith = &AnswersWith{Op: "github.issue.get"}
		}},
		{"op_answers_with_keep", func(m *Manifest) {
			op(m, "github.issue.comment.create").AnswersWith = &AnswersWith{Op: "github.issue.get", Keep: []string{"items[*].id"}}
		}},
		{"op_answers_with_content", func(m *Manifest) {
			o := op(m, "github.issue.comment.create")
			o.Content = &ContentMap{FreeText: []string{"issue.labels[*].name"}}
			o.AnswersWith = &AnswersWith{Op: "github.issue.get", Keep: []string{"issue.labels"}}
		}},
		{"rate_cost", func(m *Manifest) { op(m, "github.issue.get").RateCost = -1 }},
		{"rate_cost", func(m *Manifest) { op(m, "github.issue.get").RateCost = 3 }}, // no rate group
		// More than the bucket ever holds: the request would be refused for good.
		{"rate_cost", func(m *Manifest) {
			m.RateGroups = map[string]RateGroup{"core": {RPS: 1, Burst: 20}}
			op(m, "github.issue.get").RateCost = 21
		}},
		{"rate_cost", func(m *Manifest) {
			m.RateGroups = map[string]RateGroup{"core": {RPS: 1, Burst: 20}}
			op(m, "github.issue.get").Routes[0].RawRateCost = 21
		}},
		{"rate_cost", func(m *Manifest) {
			m.RateGroups = map[string]RateGroup{"core": {RPS: 1, Burst: 20}}
			m.Raw.RateCost = 21
		}},
		{"op_background_rate_cost", func(m *Manifest) {
			m.RateGroups = map[string]RateGroup{"core": {RPS: 1, Burst: 20}}
			o := op(m, "github.issue.get")
			o.Background, o.RateCost = true, 11
		}},
		{"rate_share", func(m *Manifest) { m.RateShare = &RateShare{By: "token"} }},
		{"rate_share", func(m *Manifest) { m.RateShare = &RateShare{By: RateShareApp, Within: "/nowhere"} }},
		{"rate_share", func(m *Manifest) { m.RateShare = &RateShare{By: RateShareAccount, Within: "/id"} }},
		{"rate_share", func(m *Manifest) { m.RateShare, m.RateGroups = &RateShare{By: RateShareAccount}, nil }},
		{"op_background_write", func(m *Manifest) { op(m, "github.issue.comment.create").Background = true }},
		{"op_long_read", func(m *Manifest) { op(m, "github.issue.get").LongRead = true }},
		{"op_raw_reads", func(m *Manifest) { longList(m, nil) }},
		{"op_raw_reads", func(m *Manifest) { longList(m, []string{"github.issue.comment.create"}) }}, // not covered
		{"op_raw_reads", func(m *Manifest) {
			longList(m, []string{"github.issue.get"}).Covers = []string{"github.issue.get", "github.issue.list"}
		}}, // one that no route returns
		{"op_raw_reads", func(m *Manifest) { // a write's own route can't be passed off as a read
			o := op(m, "github.issue.comment.create")
			o.Routes[0].RawReads = []string{"github.issue.get"}
		}},
		{"op_find", func(m *Manifest) { // the op isn't the end of a kept item
			op(m, "github.issue.get").Routes[0].Find = &Find{Items: "/items", ID: "/id", At: "/at", Text: "/text", Show: []string{"/id"}}
		}},
		{"op_raw_reads", func(m *Manifest) { // no read has this route
			o := op(m, "github.issue.comment.create")
			o.Routes = append(o.Routes, Route{Method: "GET", Path: "/repos/{owner}/{repo}/nowhere", RawReads: []string{"github.issue.get"}})
		}},
		{"op_raw_reads", func(m *Manifest) { op(m, "github.issue.get").Routes[0].RawReads = []string{"github.repo.get"} }}, // not itself, and the other has another route
		{"op_raw_reads", func(m *Manifest) {
			o := op(m, "github.issue.get")
			o.Routes = append(o.Routes, Route{Method: "GET", Path: op(m, "github.repo.get").Routes[0].Path, RawReads: []string{"github.repo.get", "github.issue.list"}})
		}}, // not itself, and only one of the others has the route
		{"op_raw_reads", func(m *Manifest) {
			op(m, "github.issue.get").Routes[0].RawReads = []string{"github.issue.get", "github.issue.comment.create"}
		}}, // a write among them
		{"op_raw_reads", func(m *Manifest) {
			op(m, "github.issue.comment.create").Routes[0].RawReads = []string{"github.issue.comment.create"}
		}}, // no read
		{"op_long_read_account", func(m *Manifest) {
			o := op(m, "github.issue.get")
			o.Background, o.LongRead, m.Account = true, true, nil
		}},
		{"op_background_no_rate", func(m *Manifest) {
			o := op(m, "github.issue.get")
			o.Background, o.RateGroup = true, ""
			m.RateGroups = nil
		}},
		{"op_raw_answers_with_unknown", func(m *Manifest) {
			op(m, "github.issue.get").RawAnswersWith = "github.issue.comment.create"
		}},
		{"op_raw_answers_with_twice", func(m *Manifest) {
			o := op(m, "github.issue.comment.create")
			o.AnswersWith, o.RawAnswersWith = &AnswersWith{Op: "github.issue.get", Keep: []string{"id"}}, "github.issue.get"
		}},
		{"op_raw_answers_with_twice", func(m *Manifest) { op(m, "github.issue.get").RawAnswersWith = "github.issue.get" }},
		{"op_raw_answers_with_no_raw", func(m *Manifest) {
			o := op(m, "github.issue.comment.create")
			o.TypedOnly, o.RawAnswersWith = true, "github.issue.get"
		}},
		{"op_covers_unknown", func(m *Manifest) {
			op(m, "github.issue.comment.create").CoversWhen = []CoversWhen{{Op: "github.nothing.set", Input: "body"}}
		}},
		{"op_covers_circle", func(m *Manifest) {
			op(m, "github.issue.comment.create").CoversWhen = []CoversWhen{{Op: "github.issue.get", Input: "body"}}
			op(m, "github.issue.get").Covers = []string{"github.issue.comment.create"}
		}},
		{"op_covers_circle", func(m *Manifest) {
			op(m, "github.issue.comment.create").Covers = []string{"github.repo.delete"}
			op(m, "github.repo.delete").CoversWhen = []CoversWhen{{Op: "github.issue.comment.create", Input: "name"}}
		}},
		{"op_covers_when_always", func(m *Manifest) {
			c := op(m, "github.issue.comment.create")
			c.Covers, c.CoversWhen = []string{"github.issue.get"}, []CoversWhen{{Op: "github.issue.get", Input: "body"}}
		}},
		{"op_covers_when_input", func(m *Manifest) {
			op(m, "github.issue.comment.create").CoversWhen = []CoversWhen{{Op: "github.issue.get", Input: "/fields/state"}}
		}},
		{"op_covers_when_not", func(m *Manifest) {
			op(m, "github.issue.comment.create").CoversWhen = []CoversWhen{{Op: "github.issue.get", Input: "body", Not: []string{"", ""}}}
		}},
		{"op_covers_when_read", func(m *Manifest) {
			op(m, "github.issue.get").CoversWhen = []CoversWhen{{Op: "github.issue.list", Input: "fields"}}
		}},
		{"op_replaced_by_unknown", func(m *Manifest) { op(m, "github.issue.get").ReplacedBy = "github.issue.get" }},
		{"op_cache_ttl", func(m *Manifest) { op(m, "github.issue.list").CacheTTL = 61 }},
		{"op_cache_ttl", func(m *Manifest) { op(m, "github.issue.comment.create").CacheTTL = 10 }},
		{"op_bind", func(m *Manifest) { op(m, "github.issue.comment.create").Bind = []string{"owner", "owner"} }},
		{"op_wire", func(m *Manifest) { op(m, "github.issue.comment.create").Wire = "stream" }},
		{"op_idempotency", func(m *Manifest) { op(m, "github.issue.comment.create").Idempotency = "maybe" }},
		{"fence_default_missing", func(m *Manifest) { delete(m.Fence, "default") }},
		{"fence_template_invalid", func(m *Manifest) { m.Fence["oauth"] = []string{"http://github.com/login/oauth/access_token"} }},
		{"fence_nested_base", func(m *Manifest) { m.Fence["default"] = append(m.Fence["default"], "https://api.github.com/v3/") }},
		{"fence_slot_invalid", func(m *Manifest) { m.Fence["app"] = []string{"https://github.com/x"} }},
		{"auth_missing", func(m *Manifest) { m.Auth.Variants = nil; m.Account = nil }},
		{"auth_kind_unknown", func(m *Manifest) { m.Auth.Variants[1].Kind = "cookie" }},
		{"auth_header_missing", func(m *Manifest) { m.Auth.Variants[1].Header = nil }},
		{"auth_path_invalid", func(m *Manifest) { m.Auth.Variants[1] = AuthVariant{ID: "bot", Kind: AuthPath} }},
		{"auth_path_invalid", func(m *Manifest) {
			m.Auth.Variants[1] = AuthVariant{ID: "bot", Kind: AuthPath, Path: &PathAuth{Prefix: "bot/"}}
		}},
		{"auth_path_invalid", func(m *Manifest) { m.Auth.Variants[1].Path = &PathAuth{Prefix: "bot"} }},
		{"auth_path_fence", func(m *Manifest) {
			m.Auth.Variants[1] = AuthVariant{ID: "bot", Kind: AuthPath, Path: &PathAuth{Prefix: "bot"}}
			m.Fence["default"] = []string{"https://api.github.com/v3/"}
		}},
		{"auth_id_invalid", func(m *Manifest) { m.Auth.Variants[1].ID = "oauth_app" }},
		{"oauth_pkce", func(m *Manifest) { m.Auth.Variants[0].OAuth.PKCE = "plain" }},
		{"oauth_client_auth", func(m *Manifest) { m.Auth.Variants[0].OAuth.ClientAuth = "none" }},
		{"oauth_authorize_params", func(m *Manifest) {
			m.Auth.Variants[0].OAuth.AuthorizeParams = map[string]string{"redirect_uri": "https://evil.example/"}
		}},
		{"oauth_authorize_params", func(m *Manifest) {
			m.Auth.Variants[0].OAuth.AuthorizeParams = map[string]string{"access_type": "offline", "prompt": "consent none"}
		}},
		{"url_outside_fence", func(m *Manifest) {
			m.Auth.Variants[0].OAuth.TokenURL = "https://github.com/login/oauth/access_token/x"
		}},
		{"auth_oauth_unexpected", func(m *Manifest) { m.Auth.Variants[1].OAuth = m.Auth.Variants[0].OAuth }},
		{"auth_variant_unreachable", func(m *Manifest) {
			m.Auth.Variants = append(m.Auth.Variants, AuthVariant{ID: "pat2", Kind: AuthBearer, Header: m.Auth.Variants[1].Header})
		}},
		{"auth_variant_unreachable", func(m *Manifest) {
			m.Auth.Variants = append(m.Auth.Variants, AuthVariant{ID: "basic", Kind: AuthBasic})
		}},
		{"account_missing", func(m *Manifest) { m.Account = nil }},
		{"account_kind", func(m *Manifest) { m.Account.Kind = &AccountKind{} }},
		// A new connector for a service people host themselves can't leave it open, and one that isn't can't claim it.
		{"account_per_server", func(m *Manifest) {
			m.Config = []ConfigField{{Name: "host", Pattern: "^[a-z.]+$"}}
			m.Fence["default"] = append(m.Fence["default"], "https://{config.host}/api/")
		}},
		{"account_per_server", func(m *Manifest) { m.Account.PerServer = new(bool) }},
		{"account_stable_id", func(m *Manifest) { m.Account.StableID = Pointers{"/node_id"} }}, // no acts_as
		{"account_stable_id", func(m *Manifest) { m.Account.StableID, m.Account.ActsAs = m.Account.ID, "/login" }},
		{"account_stable_id", func(m *Manifest) { m.Account.StableID, m.Account.ActsAs = Pointers{""}, "/login" }},
		{"account_stable_id", func(m *Manifest) {
			m.Account.StableID, m.Account.ActsAs = Pointers{"/node_id"}, "/login"
			op(m, "github.issue.get").Routes[0].Account = "/user/id"
		}},
		{"account_acts_as", func(m *Manifest) { m.Account.ActsAs = "login" }},
		// A new connector can't forget to say whether its ids are steady, nor claim a rule it has no means for.
		{"account_steady", func(m *Manifest) { m.Account.Steady = "" }},
		{"account_steady", func(m *Manifest) { m.Account = &Account{Probe: Probe{Mail: true}} }},
		{"account_steady", func(m *Manifest) { m.Account.Steady = "usually" }},
		{"account_steady", func(m *Manifest) { m.Account.Steady = SteadyStableID }}, // no stable_id
		{"account_steady", func(m *Manifest) { m.Account.StableID, m.Account.ActsAs = Pointers{"/node_id"}, "/login" }},
		{"account_steady", func(m *Manifest) { m.Account.Steady = SteadyPerson }}, // no kind
		{"account_steady", func(m *Manifest) {
			m.Account.Steady, m.Account.Kind = SteadyPerson, &AccountKind{Constant: ActorBot}
		}},
		{"account_steady", func(m *Manifest) {
			m.Account.Steady = SteadySignIn
			m.Auth.Variants = slices.DeleteFunc(m.Auth.Variants, func(v AuthVariant) bool { return v.Kind == "oauth2" })
		}},
		// The first default entry names the accounts' server: with a fixed host it would be the same for every server.
		{"account_per_server", func(m *Manifest) {
			on := true
			m.Account.PerServer = &on
			m.Config = []ConfigField{{Name: "host", Pattern: "^[a-z.]+$"}}
			m.Fence["default"] = append(m.Fence["default"], "https://{config.host}/api/")
		}},
		{"account_kind", func(m *Manifest) { m.Account.Kind = &AccountKind{BotWhen: "/type", Constant: ActorBot} }},
		{"account_kind", func(m *Manifest) { m.Account.Kind = &AccountKind{Constant: "robot"} }},
		{"account_kind", func(m *Manifest) { m.Account.Kind = &AccountKind{BotWhen: "type"} }},
		{"probe_target", func(m *Manifest) { m.Account.Probe.URL = "https://api.github.com/user" }},
		{"route_path_invalid", func(m *Manifest) { m.Account.Probe.Path = "/user/../x" }},
		{"probe_id", func(m *Manifest) { m.Account.ID = Pointers{"id"} }},
		{"probe_predicate", func(m *Manifest) { m.Account.OK = &Predicate{Pointer: "/ok", Equals: json.RawMessage("tru")} }},
		{"probe_alt_scopes", func(m *Manifest) {
			m.Account.Alt = &AltProbe{Probe: Probe{Method: "GET", Path: "/user"}, ID: Pointers{"/id"}}
		}},
		{"raw_base_not_a_base", func(m *Manifest) { m.Raw.Base = "https://uploads.github.com" }},
		{"raw_base_not_a_base", func(m *Manifest) { m.Fence["default"] = []string{"https://api.github.com/v3/"} }},
		{"raw_prefix_invalid", func(m *Manifest) { m.Raw.Prefixes = []string{"/"} }},
		{"header_request_forbidden", func(m *Manifest) { m.Headers.Request = append(m.Headers.Request, "Cookie") }},
		{"header_request_forbidden", func(m *Manifest) { m.Headers.Request = append(m.Headers.Request, "Proxy-Foo") }},
		{"header_response_forbidden", func(m *Manifest) { m.Headers.Response = append(m.Headers.Response, "Set-Cookie") }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"Authorization": "Bearer x"} }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"Content-Type": "text/plain"} }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"Proxy-Foo": "1"} }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"Transfer-Encoding": "chunked"} }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"Bad Name": "1"} }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"X-Version": "1\r\nX-Evil: 1"} }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"X-Version": ""} }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"X-Version": " 1"} }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"X-Version": "ü"} }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"User-Agent": "x"} }},
		{"header_fixed_forbidden", func(m *Manifest) { m.Headers.Fixed = map[string]string{"X-Original-URL": "/a"} }},
		{"header_fixed_forbidden", func(m *Manifest) {
			m.Headers.Fixed = map[string]string{"X-Version": "1", "x-version": "2"}
		}},
		{"header_fixed_forbidden", func(m *Manifest) {
			m.Headers.Fixed = map[string]string{"X-Version": strings.Repeat("1", MaxFixedHeaderValue+1)}
		}},
		{"rate_group_invalid", func(m *Manifest) { m.RateGroups["core"] = RateGroup{RPS: 0} }},
		{"op_rate_group_unknown", func(m *Manifest) { op(m, "github.issue.get").RateGroup = "graphql" }},
		{"op_rate_group_unknown", func(m *Manifest) { op(m, "github.issue.get").Routes[0].RateGroup = "graphql" }},
		{"op_rate_group_unknown", func(m *Manifest) { m.Raw.RateGroup = "graphql" }},
		{"op_rate_group_unknown", func(m *Manifest) { m.GraphQL.RateGroup = "graphql" }},
		{"raw_rate_group_missing", func(m *Manifest) { m.Raw.RateGroup = "" }},
		{"raw_rate_group_missing", func(m *Manifest) { m.GraphQL.RateGroup = "" }},
		{"raw_rate_group_prefix", func(m *Manifest) { m.Raw.PrefixRateGroups = map[string]string{"/gists/": "core"} }},
		{"config_pattern_invalid", func(m *Manifest) { m.Config = []ConfigField{{Name: "host", Pattern: "("}} }},
		{"extensions_unknown", func(m *Manifest) { m.Extensions = map[string]json.RawMessage{"y": json.RawMessage("1")} }},
	}
	for _, c := range cases {
		m := load(t, "github")
		c.mut(&m)
		got := codes(Lint(m))
		if !slices.Contains(got, c.code) {
			t.Errorf("%s: findings %v", c.code, got)
		}
	}
	if err := Check(load(t, "github")); err != nil {
		t.Errorf("Check: %v", err)
	}
	bad := load(t, "github")
	bad.Version = "x"
	if err := Check(bad); !errors.Is(err, ErrLint) {
		t.Errorf("Check: %v", err)
	}
}

// The manifests in this repository: the fakes' test manifests and the first-party manifests (placeholders until the
// connector blocks replace them) must decode and lint clean. Read from the workspace so pkg needs no module
// dependency on api or conformance.
func TestLintRepositoryManifests(t *testing.T) {
	var files []string
	for _, pattern := range []string{"../../conformance/fakes/manifests/*.json", "../../api/manifests/*/v*.json"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Skip("repository manifests not found next to this module")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		m, err := Decode(b)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if fs := Lint(m); len(fs) > 0 {
			t.Errorf("%s:\n%v", f, fs)
		}
		if _, err := NewRouter(m); err != nil {
			t.Errorf("%s: NewRouter: %v", f, err)
		}
	}
}

func TestDecode(t *testing.T) {
	for name, in := range map[string]string{
		"unknown field": `{"id":"x","nope":1}`,
		"trailing":      `{"id":"x"} {}`,
		"not json":      `id: x`,
		"wrong type":    `{"id":1}`,
		"pointers":      `{"account":{"probe":{"method":"GET","path":"/u"},"id":1}}`,
	} {
		if _, err := Decode([]byte(in)); !errors.Is(err, ErrInvalidManifest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Decode(make([]byte, MaxManifestBytes+1)); !errors.Is(err, ErrInvalidManifest) {
		t.Error("oversize accepted")
	}
	m, err := Decode([]byte(`{"account":{"probe":{"method":"POST","path":"/api/auth.test"},"id":["/team_id","/user_id"]}}`))
	if err != nil || !slices.Equal(m.Account.ID, Pointers{"/team_id", "/user_id"}) {
		t.Errorf("pointer list: %+v %v", m.Account, err)
	}
}

func FuzzDecodeLint(f *testing.F) {
	for _, n := range []string{"github", "jira"} {
		b, err := os.ReadFile("testdata/" + n + ".json")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Decode(b)
		if err != nil {
			return
		}
		fs := Lint(m)
		r, err := NewRouter(m)
		if len(fs) == 0 && err != nil {
			t.Fatalf("lint-clean manifest refused by NewRouter: %v", err)
		}
		if len(fs) == 0 {
			if _, err := ResolveFence(m, nil); err != nil && !TakesConfig(m) {
				t.Fatalf("lint-clean manifest without config fails ResolveFence: %v", err)
			}
			_ = r
		}
		_ = CompatFindings(m, m)
	})
}

// TestLintFixedHeaders accepts a service's required version header as a fixed header, also when the request
// allow-list names it too.
func TestLintFixedHeaders(t *testing.T) {
	m := load(t, "github")
	m.Headers.Fixed = map[string]string{"X-GitHub-Api-Version": "2022-11-28", "Notion-Version": "2022-06-28"}
	m.Headers.Request = append(m.Headers.Request, "X-GitHub-Api-Version")
	if fs := Lint(m); len(fs) != 0 {
		t.Fatalf("findings: %v", fs)
	}
}

func TestPathAuthPredicates(t *testing.T) {
	for _, ok := range []string{"", "bot", "a_b-C9", "abcdefghijklmnop"} {
		if !ValidPathPrefix(ok) {
			t.Errorf("prefix %q refused", ok)
		}
	}
	for _, bad := range []string{"../", "bot/", "a?b", "a#", "a%2f", "a.b", "a b", "ä", "abcdefghijklmnopq"} {
		if ValidPathPrefix(bad) {
			t.Errorf("prefix %q accepted", bad)
		}
	}
	for _, ok := range []string{"7000000001:AAH-x_y", "a", "-", ":"} {
		if !PathSecretOK([]byte(ok)) {
			t.Errorf("secret %q refused", ok)
		}
	}
	for _, bad := range []string{"", "a/b", "a?b", "a#b", "%2e", ".", "..", "a b", "a\n", "ä", "a.b", "a\x00"} {
		if PathSecretOK([]byte(bad)) {
			t.Errorf("secret %q accepted", bad)
		}
	}
}

// longList makes github.repo.get a long read that covers github.issue.get, with rawReads on its routes.
func longList(m *Manifest, rawReads []string) *Op {
	o := &m.Ops[slices.IndexFunc(m.Ops, func(o Op) bool { return o.ID == "github.repo.get" })]
	o.Background, o.LongRead, o.Covers = true, true, []string{"github.issue.get"}
	for i := range o.Routes {
		o.Routes[i].RawReads = rawReads
	}
	return o
}

// A long read whose routes name what they return passes, and so does another read that names itself and what else a raw request
// there returns.
func TestLintRawReads(t *testing.T) {
	m := load(t, "github")
	longList(&m, []string{"github.issue.get"})
	list := slices.IndexFunc(m.Ops, func(o Op) bool { return o.ID == "github.issue.list" })
	m.Ops[list].Routes[0].RawReads = []string{"github.issue.list", "github.issue.get"}
	get := slices.IndexFunc(m.Ops, func(o Op) bool { return o.ID == "github.issue.get" })
	// One that asks on its way for what another read's route gives leaves itself out there.
	m.Ops[list].Routes = append(m.Ops[list].Routes, Route{Method: "GET", Path: m.Ops[get].Routes[0].Path, RawReads: []string{"github.issue.get"}})
	// So does a write that looks at something first, on a GET route.
	create := slices.IndexFunc(m.Ops, func(o Op) bool { return o.ID == "github.issue.comment.create" })
	m.Ops[create].Routes = append(m.Ops[create].Routes, Route{Method: "GET", Path: m.Ops[get].Routes[0].Path, RawReads: []string{"github.issue.get"}})
	for _, f := range Lint(m) {
		if f.Code == "op_raw_reads" {
			t.Errorf("%+v", f)
		}
	}
	// A raw request there stays the read it was.
	r, err := NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.Classify("GET", "/repos/o/r/issues/1")
	if err != nil || c.Kind != KindRead || slices.Contains(c.Ops, "github.issue.comment.create@1") {
		t.Errorf("a raw read is %+v, %v", c, err)
	}
}
