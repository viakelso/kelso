package gitlab

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// GraphQL (1.7.0). Typed ops reach GitLab's GraphQL endpoint (POST https://<host>/api/graphql, the fence's exact
// entry beside the REST root) through routes whose base stands beside that entry ("https://{config.host}/api") and
// whose path spells it ("/graphql"). Each route pins the documents its op sends (documents: hashes of the normalized
// text), so the broker refuses any other document on it before sending anything: a read grant can't carry a mutation,
// as for Linear. Op code sends only the fixed documents below, with the input in the variables, never in the text
// (TestDocuments, TestManifestDocuments).

// gqlDoc is one fixed GraphQL document.
type gqlDoc struct {
	name string // the operation name, sent as operationName
	text string
}

// gqlRequest is a GraphQL request body.
type gqlRequest struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName"`
	Variables     map[string]any `json:"variables,omitempty"`
}

// msgGraphQL is the message of a GraphQL error answer: GitLab's messages can quote input, so none is passed on.
const msgGraphQL = "GitLab refused the GraphQL query"

// gqlNotFound starts GitLab's GraphQL message for a resource that doesn't exist or the token can't read.
const gqlNotFound = "The resource that you are attempting to access does not exist"

// gql sends one document with its variables and decodes the answer's data into out. A non-2xx status is ErrorFor's
// error; a 2xx answer with GraphQL errors is not_found for GitLab's "does not exist or you don't have permission"
// answer, transient for a timeout (GitLab's 30 s request timeout) and invalid_input otherwise, all with fixed text;
// a 2xx answer without data is kit.ErrUpstreamBody.
func gql(ctx kit.Ctx, d gqlDoc, vars map[string]any, out any) error {
	resp, err := ctx.DoRaw(ctx.Request("POST", "/graphql",
		kit.JSON(gqlRequest{Query: d.text, OperationName: d.name, Variables: vars})))
	if err != nil {
		return err
	}
	if resp == nil || resp.Status < 200 || resp.Status > 299 {
		return ErrorFor(resp, now(ctx))
	}
	var env struct {
		Data   json.RawMessage   `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(resp.Body, &env); err != nil {
		return kit.ErrUpstreamBody
	}
	if len(env.Errors) > 0 {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(env.Errors[0], &e)
		if strings.HasPrefix(e.Message, gqlNotFound) {
			return &kit.Error{Class: kit.ErrNotFound, Status: resp.Status, Message: "the work item does not exist or the account can't read it"}
		}
		if m := strings.ToLower(e.Message); strings.Contains(m, "timeout") || strings.Contains(m, "timed out") {
			return &kit.Error{Class: kit.ErrTransient, Status: resp.Status, Message: "GitLab timed out answering the GraphQL query"}
		}
		return &kit.Error{Class: kit.ErrInvalidInput, Status: resp.Status, Message: msgGraphQL}
	}
	if d := bytes.TrimSpace(env.Data); len(d) == 0 || string(d) == "null" {
		return kit.ErrUpstreamBody
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return kit.ErrUpstreamBody
	}
	return nil
}

// gqlPageInfo is a connection's page info.
type gqlPageInfo struct {
	HasNextPage bool   `json:"hasNextPage"`
	EndCursor   string `json:"endCursor"`
}

// rest sets the page's state from the page info and returns its next: more behind a cursor kelso can't carry makes
// the page short (service_cap), not whole (kit.PageState.Rest).
func (p gqlPageInfo) rest(st *kit.PageState) string { return st.Rest(p.HasNextPage, p.EndCursor) }

// Global ids (gid://gitlab/<Type>/<id>), as GraphQL names objects.
const gidPrefix = "gid://gitlab/"

// gid is the global id of an object of a type.
func gid(typ string, id int64) string { return gidPrefix + typ + "/" + strconv.FormatInt(id, 10) }

// gidID returns the numeric id of a global id of the given type, or 0 when it is of another type or shape.
func gidID(typ, g string) int64 {
	rest, ok := strings.CutPrefix(g, gidPrefix+typ+"/")
	if !ok {
		return 0
	}
	n, ok := parseID(rest)
	if !ok || strings.HasPrefix(rest, "0") {
		return 0
	}
	return n
}
