package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Raw requests: `kelso http` and `kelso graphql` send one REST or GraphQL request to a connected service.
// The gateway classifies it (an op route, a pinned query, a pattern, else unknown) and decides it like any call;
// the token needs the http:raw or graphql:raw scope.

var rawFlags = []argv.Flag{
	{Name: "dry-run", Field: "_dry_run", Kind: argv.Bool, Help: "show the decision without executing or creating an approval"},
	{Name: "wait", Field: "_wait", Kind: argv.Bool, Help: "if held for approval, wait for the decision and print the result"},
	{Name: "timeout", Field: "_timeout", Kind: argv.String, Help: "how long --wait waits (Go duration, default 10m)"},
	{Name: "envelope", Field: "_envelope", Kind: argv.Bool, Help: "print the whole call response: data, screening, decision and account"},
}

func init() {
	register(&command{
		name:    "http",
		summary: "Send one REST request to a connected service (needs the http:raw scope, and ops:write for a change)",
		examples: []string{
			"kelso http github GET /repos/acme/api/issues state=open",
			"kelso http github@work POST /repos/acme/api/issues --body '{\"title\":\"Flaky test\"}'",
			"kelso http google@inbox POST /upload/drive/v3/files uploadType=media --body @chart.png --content-type image/png",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "service", Required: true}, {Name: "method", Required: true},
			{Name: "path", Required: true}, {Name: "query", Variadic: true}},
			Flags: append([]argv.Flag{
				{Name: "body", Kind: argv.String, Help: "the body: JSON (sent as application/json), @file, or text with --content-type; a file that isn't UTF-8 text is sent byte for byte"},
				{Name: "content-type", Kind: argv.String, Help: "the --body's media type (text: text/plain; bytes that aren't text: application/octet-stream)"},
				{Name: "header", Kind: argv.Each, Help: "a request header Name:value the connector allows (repeatable)"},
			}, rawFlags...)},
		run: func(ctx context.Context, inv *invocation) error {
			req := api.RawHTTPRequest{Method: api.RawHTTPRequestMethod(strings.ToUpper(inv.str("method"))), Path: inv.str("path")}
			if q := inv.strs("query"); len(q) > 0 {
				m := map[string][]string{}
				for _, kv := range q {
					k, v, ok := strings.Cut(kv, "=")
					if !ok || k == "" {
						return clierr.Usage("query parameters are key=value: " + output.Clean(kv))
					}
					m[k] = append(m[k], v)
				}
				req.Query = &m
			}
			if hs := inv.list("header"); len(hs) > 0 {
				m := map[string]string{}
				for _, h := range hs {
					k, v, ok := strings.Cut(h, ":")
					if !ok || strings.TrimSpace(k) == "" {
						return clierr.Usage("headers are Name:value: " + output.Clean(h))
					}
					m[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
				req.Headers = &m
			}
			if b := inv.str("body"); b != "" {
				raw, err := inv.bodyArg(b)
				if err != nil {
					return err
				}
				ct := inv.str("content_type")
				var v any
				switch {
				case !utf8.Valid(raw):
					// Bytes that aren't UTF-8 text (an image) can't ride in a JSON string: they go as body_base64,
					// byte for byte (application/octet-stream unless --content-type says otherwise).
					enc := base64.StdEncoding.EncodeToString(raw)
					req.BodyBase64 = &enc
					if ct != "" {
						req.ContentType = &ct
					}
				case ct != "":
					req.Body, req.ContentType = string(raw), &ct
				case json.Unmarshal(raw, &v) == nil:
					req.Body = v
				default:
					return clierr.Usage("--body is not JSON; give --content-type to send text")
				}
			} else if inv.str("content_type") != "" {
				return clierr.Usage("--content-type goes with --body")
			}
			return inv.rawCall(ctx, "http", req)
		},
	})
	register(&command{
		name:    "graphql",
		summary: "Send one GraphQL operation to a connected service (needs the graphql:raw scope, and ops:write for a change)",
		examples: []string{
			"kelso graphql github 'query Viewer { viewer { login } }'",
			"kelso graphql github@work @query.graphql --var owner=acme --operation Repo",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "service", Required: true}, {Name: "query", Required: true}},
			Flags: append([]argv.Flag{
				{Name: "var", Kind: argv.Each, Help: "a variable name=value; the value is JSON when it parses, else a string (repeatable)"},
				{Name: "variables", Kind: argv.String, Help: "the variables as a JSON object, or @file"},
				{Name: "operation", Kind: argv.String, Help: "the operation to run when the document has several"},
			}, rawFlags...)},
		run: func(ctx context.Context, inv *invocation) error {
			q, err := inv.bodyArg(inv.str("query"))
			if err != nil {
				return err
			}
			req := api.RawGraphQLRequest{Query: string(q)}
			if op := inv.str("operation"); op != "" {
				req.OperationName = &op
			}
			vars := map[string]any{}
			if v := inv.str("variables"); v != "" {
				raw, err := inv.bodyArg(v)
				if err != nil {
					return err
				}
				if err := decodeExact(raw, &vars); err != nil || vars == nil {
					return clierr.Usage("--variables is not a JSON object")
				}
			}
			if err := namedValues(vars, inv.list("var"), "variables"); err != nil {
				return err
			}
			if len(vars) > 0 {
				req.Variables = &vars
			}
			return inv.rawCall(ctx, "graphql", req)
		},
	})
}

// strs returns a variadic argument.
func (inv *invocation) strs(name string) []string {
	v, _ := inv.res.Args[name].([]string)
	return v
}

// bodyArg reads "@file" through the command's file gate; anything else is the value itself.
func (inv *invocation) bodyArg(s string) ([]byte, error) {
	if path, ok := strings.CutPrefix(s, "@"); ok {
		return inv.readFile(path)
	}
	return []byte(s), nil
}

// rawAccount is the connection of a raw request: the account the command names (service@ref), else the service's
// only account.
func (inv *invocation) rawAccount(ctx context.Context) (string, error) {
	service, ref, _ := strings.Cut(inv.str("service"), "@")
	conn, err := inv.chosenAccount(ctx, service, ref)
	if err != nil || conn != "" {
		return conn, err
	}
	res, err := inv.resolution(ctx)
	if err != nil {
		return "", err
	}
	var ids []string
	if res.Accounts.Source != nil {
		all, err := res.Accounts.Source.Connections(ctx)
		if err != nil {
			return "", err
		}
		for _, c := range all {
			if c.Service == service {
				ids = append(ids, c.ID)
			}
		}
	}
	switch len(ids) {
	case 1:
		return ids[0], nil
	case 0:
		return "", clierr.Usage("no account of " + output.Clean(service) + "; `kelso connections list` lists them")
	}
	return "", clierr.Usage(output.Clean(service) + " has several accounts; name one: " + output.Clean(service) + "@<account>")
}

func (inv *invocation) rawCall(ctx context.Context, tier string, req any) error {
	conn, err := inv.rawAccount(ctx)
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return clierr.Usage("the request is not valid JSON")
	}
	dry := inv.flag("_dry_run")
	var res200 *api.CallResult
	var res202 *api.ApprovalRequired
	if tier == "http" {
		params := &api.CallHTTPParams{}
		if dry {
			params.KelsoDryRun = &dry
		}
		r, err := s.api().CallHTTPWithBodyWithResponse(ctx, conn, params, "application/json", bytes.NewReader(body))
		if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
			return err
		}
		res200, res202 = r.JSON200, r.JSON202
	} else {
		params := &api.CallGraphQLParams{}
		if dry {
			params.KelsoDryRun = &dry
		}
		r, err := s.api().CallGraphQLWithBodyWithResponse(ctx, conn, params, "application/json", bytes.NewReader(body))
		if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
			return err
		}
		res200, res202 = r.JSON200, r.JSON202
	}
	if res202 != nil {
		return inv.held(ctx, res202)
	}
	return inv.printCallResult(ctx, res200)
}

// decodeExact decodes one JSON value with numbers kept as written (json.Number), so an integer beyond 2^53 is sent
// as typed, never rounded through a float64 (the gateway refuses one it can't hash exactly, saying to send it as a
// string).
func decodeExact(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the value")
	}
	return nil
}

// namedValues adds name=value pairs to m: the value is JSON when it parses (numbers exact), else a string. Each
// pair is one use of the flag, so a value may hold commas. what names the pairs in errors.
func namedValues(m map[string]any, pairs []string, what string) error {
	for _, kv := range pairs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return clierr.Usage(what + " are name=value: " + output.Clean(kv))
		}
		var x any
		if decodeExact([]byte(v), &x) != nil {
			x = v
		}
		m[k] = x
	}
	return nil
}
