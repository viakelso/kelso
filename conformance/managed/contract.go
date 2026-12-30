package managed

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/schemas"
)

// Contract is the OpenAPI document as a check of requests and answers.
type Contract struct {
	doc    map[string]any
	routes []route

	mu       sync.Mutex
	compiler *jsonschema.Compiler
	compiled map[string]*jsonschema.Schema
}

type route struct {
	method, id string
	segments   []string
	pointer    string
}

const (
	documentURL = "kelso:openapi"
	answersURL  = "kelso:managed-answers"
)

// LoadContract reads the document of this checkout.
var LoadContract = sync.OnceValues(func() (*Contract, error) {
	var y any
	if err := yaml.Unmarshal(openapi.Spec, &y); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(y)
	if err != nil {
		return nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	c := &Contract{doc: doc.(map[string]any), compiler: jsonschema.NewCompiler(), compiled: map[string]*jsonschema.Schema{}}
	c.compiler.DefaultDraft(jsonschema.Draft2020)
	c.compiler.AssertFormat()
	if err := c.compiler.AddResource(documentURL, doc); err != nil {
		return nil, err
	}
	answers, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.ManagedAnswersV1))
	if err != nil {
		return nil, err
	}
	if err := c.compiler.AddResource(answersURL, answers); err != nil {
		return nil, err
	}
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		return nil, err
	}
	for _, o := range ops {
		c.routes = append(c.routes, route{method: o.Method, id: o.ID, segments: strings.Split(o.Route, "/"),
			pointer: "/paths/" + escape(o.Route) + "/" + strings.ToLower(o.Method)})
	}
	// A route without a parameter wins over one that has one in its place.
	slices.SortStableFunc(c.routes, func(a, b route) int {
		return strings.Count(a.pointer, "{") - strings.Count(b.pointer, "{")
	})
	return c, nil
})

func escape(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1") }

// Match finds the operation of a request and its path parameters.
func (c *Contract) Match(method string, u *url.URL) (id string, params map[string]string) {
	got := strings.Split(u.EscapedPath(), "/")
	for _, r := range c.routes {
		if r.method != method || len(r.segments) != len(got) {
			continue
		}
		params = map[string]string{}
		ok := true
		for i, s := range r.segments {
			v, err := url.PathUnescape(got[i])
			if name, isParam := strings.CutPrefix(s, "{"); isParam && err == nil && v != "" {
				params[strings.TrimSuffix(name, "}")] = v
			} else if s != v {
				ok = false
				break
			}
		}
		if ok {
			return r.id, params
		}
	}
	return "", nil
}

func (c *Contract) at(pointer string) (any, bool) {
	var v any = c.doc
	for _, p := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")]; !ok {
			return nil, false
		}
		if ref, ok := v.(map[string]any)["$ref"].(string); ok {
			if v, ok = c.at(strings.TrimPrefix(ref, "#")); !ok {
				return nil, false
			}
		}
	}
	return v, true
}

// Managed checks an answer against api/schemas/managed-answers.v1.json, which has what the document's general schemas
// can't say. Kind is an entry of its $defs.
func (c *Contract) Managed(kind string, body []byte) error {
	return c.validate(answersURL+"#/$defs/"+kind, body)
}

func (c *Contract) check(pointer string, body []byte) error {
	return c.validate(documentURL+"#"+pointer, body)
}

func (c *Contract) validate(schema string, body []byte) error {
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return errors.New("not JSON")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.compiled[schema]
	if s == nil {
		if s, err = c.compiler.Compile(schema); err != nil {
			return err
		}
		c.compiled[schema] = s
	}
	return s.Validate(v)
}

// Has says whether id is an operationId of the contract.
func (c *Contract) Has(id string) bool {
	_, ok := c.route(id)
	return ok
}

func (c *Contract) route(id string) (route, bool) {
	i := slices.IndexFunc(c.routes, func(r route) bool { return r.id == id })
	if i < 0 {
		return route{}, false
	}
	return c.routes[i], true
}

// Request checks a JSON body. An operation without a body takes none.
func (c *Contract) Request(id string, body []byte) error {
	r, ok := c.route(id)
	if !ok {
		return fmt.Errorf("no operation %s", id)
	}
	p := r.pointer + "/requestBody/content/application~1json/schema"
	if _, ok := c.at(p); !ok {
		if len(bytes.TrimSpace(body)) > 0 {
			return errors.New("the operation takes no body")
		}
		return nil
	}
	return c.check(p, body)
}

// Answer checks an answer's status, media type and body.
func (c *Contract) Answer(id string, status int, contentType string, body []byte) error {
	r, ok := c.route(id)
	if !ok {
		return fmt.Errorf("no operation %s", id)
	}
	p := r.pointer + "/responses/" + strconv.Itoa(status)
	got, ok := c.at(p)
	if !ok {
		if status < 400 {
			return fmt.Errorf("the contract has no status %d for %s", status, id)
		}
		if got, ok = c.at(r.pointer + "/responses/default"); !ok {
			return fmt.Errorf("the contract has no status %d for %s", status, id)
		}
		p = r.pointer + "/responses/default"
	}
	// A shared answer is behind a $ref, which a JSON pointer doesn't follow.
	if m, isMap := c.raw(p).(map[string]any); isMap {
		if ref, isRef := m["$ref"].(string); isRef {
			p = strings.TrimPrefix(ref, "#")
		}
	}
	content, _ := got.(map[string]any)["content"].(map[string]any)
	if len(content) == 0 {
		if len(body) > 0 {
			return fmt.Errorf("%d has no body in the contract", status)
		}
		return nil
	}
	ct, _, _ := strings.Cut(contentType, ";")
	if _, ok := content[ct]; !ok {
		return fmt.Errorf("content type %q isn't in the contract for %d", contentType, status)
	}
	return c.check(p+"/content/"+escape(ct)+"/schema", body)
}

func (c *Contract) raw(pointer string) any {
	var v any = c.doc
	for _, p := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		m, _ := v.(map[string]any)
		v = m[strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")]
	}
	return v
}
