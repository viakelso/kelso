// Package confluence is the Confluence surface of the atlassian connector (31 Several API surfaces;
// 09 Confluence Cloud): typed ops for Confluence Cloud on connectors/kit, which connectors/atlassian assembles with
// the Jira surface. Its manifest is api/manifests/atlassian/v1.yaml; the broker enforces its routes and fence
// without trusting this code.
//
// Ops:
//
//	atlassian.confluence.space.list              spaces the account can view
//	atlassian.confluence.space.get               one space
//	atlassian.confluence.page.get                one page, with its body in storage format and its version
//	atlassian.confluence.page.search             pages by text, title, label, the account's involvement or last
//	                                             change (CQL kelso builds), in a space or all, with author and updater
//	atlassian.confluence.page.children.list      a page's child pages
//	atlassian.confluence.page.comment.list       a page's footer comments
//	atlassian.confluence.attachment.list         a page's attachments
//	atlassian.confluence.attachment.get          one attachment of a page (the download's metadata step)
//	atlassian.confluence.attachment.download     one attachment's bytes
//	atlassian.confluence.page.create             create a page (write, outward)
//	atlassian.confluence.page.update             change a page's title or body at the version the caller read (write)
//	atlassian.confluence.page.comment.create     add a footer comment (write, outward)
//	atlassian.confluence.attachment.upload       attach a staged file to a page (write, outward)
//
// # Cloud only
//
// Every op speaks Confluence Cloud's REST API v2 (/wiki/api/v2/), and v1 (/wiki/rest/api/) where v2 has no route:
// CQL search, attachment download and upload. Confluence Data Center is another server with its own host and token
// and has no v2 API, so every op refuses a connection that isn't an Atlassian Cloud site (<site>.atlassian.net)
// with invalid_input, before any request.
//
// # Targets are ids
//
// A space's key can change; its id can't. The canonical targets are ids, decimal strings: targets.space is the space
// id and targets.page the page id. Every op on a page takes the space too and checks that the page is in that space
// before it returns or writes anything (not_found otherwise, with text that reads like Confluence's own), so a
// policy on targets.space holds for page ids. A search without a space has no space target, so a rule that allows
// by targets.space doesn't allow it, and every item names its space for the content scope.
//
// Search never takes CQL from the caller: it builds the query from fields (text, title, label, the space id), each
// value quoted and escaped, so a caller can't widen it to other spaces or content types. The account's involvement
// (mentioned, creator, contributor) is one of three fixed clauses on CQL's user fields with currentUser(), the
// account the API token authenticates (CQL allows currentUser() to signed-in users only, which a token's request
// is); since is lastmodified >= "yyyy-MM-dd HH:mm", the date in the account's time zone (CQL reads dates in it),
// which the first page reads from /user/current and the op's cursor carries to later pages. Each hit names who
// created the page and who made its current version (v1's history.createdBy and version.by: account id and display
// name). People follow Jira's rule: <role> is a User (id and name), <role>_id a bare account id.
//
// Op code never sees a credential and has no HTTP client: every request goes through kit.Ctx. Service errors come
// back as *kit.Error, refined for Confluence's error shape by ErrorFor; messages are the kit's capped and scrubbed
// service text, never request or response bodies.
package confluence

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Surface is the surface of the atlassian connector these ops are on: their ids start with "atlassian.confluence.".
const Surface = "confluence"

// CloudSuffix is the host suffix of Atlassian Cloud sites.
const CloudSuffix = ".atlassian.net"

// Ops returns every op of the Confluence surface, in catalog order.
func Ops() []kit.AnyOp {
	return []kit.AnyOp{
		SpaceList, SpaceGet,
		PageGet, PageSearch, PageChildren, PageCommentList,
		AttachmentList, AttachmentGet, AttachmentDownload,
		PageCreate, PageUpdate, PageCommentCreate, AttachmentUpload,
	}
}

// Cloud reports whether the connection is an Atlassian Cloud site.
func Cloud(c kit.Connection) bool {
	return strings.HasSuffix(strings.ToLower(c.Config["host"]), CloudSuffix)
}

// errDataCenter refuses a connection that isn't an Atlassian Cloud site (the package doc).
var errDataCenter = &kit.CallError{Code: problem.InvalidInput,
	Reason: "Confluence ops need an Atlassian Cloud site (<site>.atlassian.net); Confluence Data Center is not supported"}

// cloudOnly refuses a Data Center connection.
func cloudOnly(ctx kit.Ctx) error {
	if !Cloud(ctx.Connection()) {
		return errDataCenter
	}
	return nil
}

// --- targets ---

// errBadTarget refuses a target value that is not a Confluence id.
var errBadTarget = errors.New("confluence: not a Confluence id")

// maxID bounds an id's digits: Confluence ids are 64-bit integers.
const maxID = 19

// canonicalID returns the canonical form of a numeric id: decimal digits without leading zeros. Keys are refused.
func canonicalID(v string) (string, error) {
	t := strings.TrimLeft(v, "0")
	if t == "" || len(v) > 64 || len(t) > maxID || strings.Trim(t, "0123456789") != "" {
		return "", errBadTarget
	}
	return t, nil
}

// CanonicalSpace canonicalises a space id ("098305" → "98305").
func CanonicalSpace(_ kit.Ctx, v string) (string, error) { return canonicalID(v) }

// CanonicalPage canonicalises a page id.
func CanonicalPage(_ kit.Ctx, v string) (string, error) { return canonicalID(v) }

// SpaceRef names a space by id.
type SpaceRef struct {
	Space string `json:"space" kelso:"summary,target,wire=spaceId" doc:"Space id (numeric, as atlassian.confluence.space.list returns it; not the key)." jsonschema:"minLength=1,maxLength=19,pattern=^[1-9][0-9]*$"`
}

// PageRef names a page by id within its space.
type PageRef struct {
	SpaceRef
	Page string `json:"page" kelso:"summary,target,wire=pageId" doc:"Page id (numeric, as atlassian.confluence.page.search returns it)." jsonschema:"minLength=1,maxLength=19,pattern=^[1-9][0-9]*$"`
}

var (
	spaceTargets = kit.Targets{"space": CanonicalSpace}
	pageTargets  = kit.Targets{"space": CanonicalSpace, "page": CanonicalPage}
)

// msgOtherSpace is the fixed text of the space check: the page exists but not in the space the caller named. It
// reads like Confluence's own not_found, so the caller learns nothing about pages outside the space.
const msgOtherSpace = "page not found in that space"

// notInSpace is the space check's refusal.
func notInSpace() *kit.Error {
	return &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: msgOtherSpace}
}

// --- requests ---

// request builds a request that asks for JSON.
func request(ctx kit.Ctx, method, path string, opts ...kit.RequestOption) *kit.Request {
	return ctx.Request(method, path, append(opts, kit.Header("Accept", "application/json"))...)
}

// now returns the Ctx's time when it has one (kit.Clock), for HTTP-date Retry-After values.
func now(ctx kit.Ctx) time.Time {
	if c, ok := ctx.(kit.Clock); ok {
		return c.Now()
	}
	return time.Now()
}

// do sends a request and decodes the JSON answer into out (nil discards it); a non-2xx answer is a *kit.Error
// refined for Confluence (ErrorFor).
func do(ctx kit.Ctx, req *kit.Request, out any) error {
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return err
	}
	if se := ErrorFor(resp, now(ctx)); se != nil {
		return se
	}
	return kit.Decode(ctx, resp, out)
}

// ErrorFor classifies a Confluence response with a non-2xx status: kit.ErrorFor, with the message taken from
// Confluence's v2 error shape ({"errors": [{"title": …}]}) when the kit found none. It returns nil for a 2xx status.
func ErrorFor(resp *kit.Response, now time.Time) *kit.Error {
	if resp != nil && resp.Status >= 200 && resp.Status <= 299 {
		return nil
	}
	se := kit.ErrorFor(resp, now)
	if resp == nil || se.Class == kit.ErrAuthInvalid {
		return se
	}
	var body struct {
		Errors []struct {
			Title string `json:"title"`
		} `json:"errors"`
	}
	if json.Unmarshal(resp.Body, &body) == nil && len(body.Errors) > 0 && body.Errors[0].Title != "" {
		if msg := kit.Scrub(body.Errors[0].Title, kit.MaxErrorMessage); msg != "" {
			se.Message = msg
		}
	}
	return se
}

// cursorOf returns the cursor parameter of a v2 or v1 next link ("/wiki/api/v2/spaces?cursor=…&limit=25"), "" for
// none. The link is the service's; only its cursor value is kept, and only when it is a plain token.
func cursorOf(next string) (string, error) {
	if next == "" {
		return "", nil
	}
	u, err := url.Parse(next)
	if err != nil {
		return "", kit.ErrCursorInvalid
	}
	c := u.Query().Get("cursor")
	if c == "" || len(c) > kit.MaxServiceCursorLen || strings.ContainsAny(c, " \t\r\n") {
		return "", kit.ErrCursorInvalid
	}
	return c, nil
}

// pageLimit is the page size of a list: the caller's, or 25, up to Confluence's maximum of 250 per request.
func pageLimit(n int) int { return kit.Limit(n, 25, 250) }

// links is the _links of a v2 list.
type links struct {
	Next string `json:"next"`
	Base string `json:"base"`
}

// siteURL makes a page's web URL from the site's host and a webui path ("/spaces/ENG/pages/1001").
func siteURL(host, webui string) string {
	if host == "" || webui == "" || !strings.HasPrefix(webui, "/") || strings.HasPrefix(webui, "//") {
		return ""
	}
	return "https://" + host + "/wiki" + webui
}
