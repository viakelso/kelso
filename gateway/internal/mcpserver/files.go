package mcpserver

import (
	"context"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
)

// Files on the remote MCP surface (25 The remote MCP surface). Remote clients have no disk kelso can write to and can't
// add DPoP to a plain GET, so a download result carries, next to its structured content:
//
//   - for a handle, a resource_link with uri kelso-file:fh_…, the sanitised name, the safe type and the size,
//     which the server answers through resources/read as an embedded blob while the handle lives, up to
//     MaxFileBlob within the gateway's memory budget (file_too_large_for_mcp, without a URL, above it);
//   - for an image (PNG, JPEG, GIF, WebP) up to MaxFileImage asked for inline, the image itself as image content,
//     fetched through the same handle (binary for taint); text asked for inline is already content.text.
//
// kelso-file: resources never appear in resources/list (always empty) or resources/templates/list, and
// resources/subscribe is not supported: the server declares the resources capability without subscribe or
// listChanged, and only when Config.Files is set.

// FileScheme is the URI scheme of a handle resource.
const FileScheme = "kelso-file:"

// Limits of 25 The remote MCP surface.
const (
	MaxFileBlob  = 8 << 20 // a resources/read blob
	MaxFileImage = 1 << 20 // an image returned as image content
)

// FileReader fetches a handle's content in memory (*files.Fetcher): the claim, the re-decision, the file step, the
// taint commit before the content is returned, and the audit entry, as a GET /v1/files/{handle}.
type FileReader interface {
	Blob(ctx context.Context, p core.Principal, id core.FileHandleID, max int64) (files.Blob, error)
}

// imageTypes are the types an inline image may be returned as.
var imageTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true}

// fileContent is the extra content of a download result (see the package comment above): a resource_link for a
// handle, and the image itself for an image asked for inline. nil for any other result.
func (sess *session) fileContent(ctx context.Context, output json.RawMessage, download bool) []mcp.Content {
	// Only a download op's result carries a handle: another op's output shaped like one gets nothing.
	if sess.s.cfg.Files == nil || len(output) == 0 || !download {
		return nil
	}
	var r kit.FileResult
	if json.Unmarshal(output, &r) != nil || r.Content.Deliver != kit.DeliverHandle || r.Content.Handle == "" {
		return nil
	}
	id := handleOf(FileScheme + r.Content.Handle)
	if id == "" {
		return nil
	}
	typ := kit.NormalizeMediaType(r.File.Type)
	if r.Content.Fallback == kit.FallbackBinary && imageTypes[typ] && r.File.Size != nil && *r.File.Size <= MaxFileImage {
		b, err := sess.s.cfg.Files.Blob(ctx, sess.p, id, MaxFileImage)
		if err == nil {
			if imageTypes[b.Type] && !b.Sent.Withheld && !b.Sent.Transformed {
				return []mcp.Content{&mcp.ImageContent{Data: b.Data, MIMEType: b.Type}}
			}
			// The fetch spent the handle's success: what it delivered (a withheld marker, or bytes that are not the
			// image declared) is the content, not a link that now answers file_handle_gone.
			return []mcp.Content{&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: FileScheme + string(id),
				MIMEType: b.Type, Blob: b.Data}}}
		}
		if kelso.CodeOf(err) == problem.FileHandleGone {
			// Used up, by an answer that was prepared and never sent, or by another reader: a link would lead nowhere.
			return []mcp.Content{&mcp.TextContent{Text: "The image could not be delivered: its file handle is used up or has expired. The download has to run again to get it."}}
		}
		// Not fetched: the link stays (the handle may still have attempts left).
	}
	// No mimeType: the declared type is the service's claim, not the type resources/read serves.
	return []mcp.Content{&mcp.ResourceLink{URI: FileScheme + string(id), Name: files.SanitizeName(r.File.Name, id),
		Size: r.File.Size}}
}
