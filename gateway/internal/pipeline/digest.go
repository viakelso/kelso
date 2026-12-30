package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// digestOfShown makes an inline file's content.sha256 the digest of the text the caller gets (25 Output): op code
// takes it before the filter runs. out is in after the filter. Text the filter left alone keeps its digest and out is
// returned byte for byte; a result whose text is gone has no digest.
func digestOfShown(def core.OpDef, in, out json.RawMessage) (json.RawMessage, error) {
	if def.Op.Transfer != manifest.TransferDownload {
		return out, nil
	}
	was, now := inlineText(in), inlineText(out)
	if was != nil && now != nil && *was == *now {
		return out, nil
	}
	var doc, content map[string]json.RawMessage
	if json.Unmarshal(out, &doc) != nil || json.Unmarshal(doc["content"], &content) != nil {
		return out, nil // the filter replaced the content whole: no digest is left in it
	}
	if _, ok := content["sha256"]; !ok {
		return out, nil
	}
	delete(content, "sha256")
	if now != nil {
		sum := sha256.Sum256([]byte(*now))
		content["sha256"] = json.RawMessage(`"` + hex.EncodeToString(sum[:]) + `"`)
	}
	b, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	doc["content"] = b
	return json.Marshal(doc)
}

// inlineText is a file result's content.text; nil when it has none.
func inlineText(doc json.RawMessage) *string {
	var d struct {
		Content struct {
			Text *string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(doc, &d) != nil {
		return nil
	}
	return d.Content.Text
}

// auditedFile is a call's file object with sha256 as the digest of the bytes delivered (25 Audit); "" when none were.
// The runtime's own is of the text before the filter. Every other value is returned as it is.
func auditedFile(file any, sha string) any {
	f, ok := file.(audit.File)
	if !ok || f.Deliver != kit.DeliverInline {
		return file
	}
	f.SHA256 = sha
	return f
}

// shownDigest is the content.sha256 of a screened file result; "" when it has none.
func shownDigest(out json.RawMessage) string {
	var d struct {
		Content struct {
			SHA256 string `json:"sha256"`
		} `json:"content"`
	}
	if json.Unmarshal(out, &d) != nil {
		return ""
	}
	return d.Content.SHA256
}
