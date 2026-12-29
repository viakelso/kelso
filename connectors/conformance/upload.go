package conformance

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Upload steps (docs/design/25-files.md, Uploads). The conformance Ctx plays the gateway and the broker
// for an upload op: Stage answers the case's staged file, and Upload sends prefix ‖ file ‖ suffix on the op's
// upload route, through the same checks as any request. Golden files record the body as text with the multipart
// boundary replaced (it is random), and binary content as its size and SHA-256.

// StagedFile is an upload case's staged file.
type StagedFile struct {
	Name    string
	Type    string
	Content []byte
}

// DefaultStage is the staged file of an upload case that names none.
var DefaultStage = StagedFile{Name: "report.txt", Type: "text/plain", Content: []byte("nightly report: all green\n")}

// StageID is the stage id of the Ctx's i-th staged file: stg_ and 26 of the i-th letter (stg_aaaa… first).
func StageID(i int) string { return "stg_" + strings.Repeat(string(rune('a'+i%26)), 26) }

// stagedFiles is the Ctx's staged files: StagedFiles, else Staged.
func (c *Ctx) stagedFiles() []*StagedFile {
	if len(c.StagedFiles) > 0 {
		return c.StagedFiles
	}
	if c.Staged != nil {
		return []*StagedFile{c.Staged}
	}
	return nil
}

// Stages answers the Ctx's staged files (set by the suite for upload ops); none refuses Stages and Upload.
func (c *Ctx) Stages() ([]kit.StageInfo, error) {
	files := c.stagedFiles()
	if len(files) == 0 {
		return nil, kit.ErrNoUploader
	}
	out := make([]kit.StageInfo, len(files))
	for i, f := range files {
		sum := sha256.Sum256(f.Content)
		out[i] = kit.StageInfo{ID: StageID(i), Name: f.Name, Size: int64(len(f.Content)), Type: f.Type,
			SHA256: hex.EncodeToString(sum[:])}
	}
	return out, nil
}

// Upload sends an upload step (kit.Uploader): each staged file at most once per run.
func (c *Ctx) Upload(req *kit.Request, body kit.UploadBody) (*kit.Response, error) {
	files := c.stagedFiles()
	if len(files) == 0 || c.Previewing {
		return nil, kit.ErrNoUploader
	}
	violation := func(why string) (*kit.Response, error) {
		c.Violations = append(c.Violations, why)
		return nil, &kit.CallError{Code: problem.Internal, Reason: why}
	}
	parts := body.Files
	if len(parts) == 0 {
		if len(files) != 1 {
			return violation("kit.Upload without Files on a call of several files")
		}
		parts = []kit.UploadFile{{Stage: StageID(0), Encoding: body.Encoding}}
	} else if body.Encoding != "" {
		return violation("kit.Upload with Files and a body Encoding")
	}
	if c.sentStages == nil {
		c.sentStages = map[string]bool{}
	}
	step := &uploadStep{ctype: body.ContentType}
	b := append([]byte{}, body.Prefix...)
	for i, p := range parts {
		k := -1
		for j := range files {
			if StageID(j) == p.Stage {
				k = j
			}
		}
		switch {
		case k < 0:
			return violation("kit.Upload of a stage that is not the call's: " + p.Stage)
		case c.sentStages[p.Stage]:
			return violation("kit.Upload sent a staged file twice in one op run")
		}
		c.sentStages[p.Stage] = true
		file, ok := encodePart(p.Encoding, files[k].Content)
		if !ok {
			return violation("kit.Upload with an unknown encoding " + p.Encoding)
		}
		if i > 0 {
			b = append(b, p.Gap...)
		}
		b = append(b, file...)
		step.parts = append(step.parts, uploadPart{file: file, raw: files[k].Content, enc: p.Encoding})
		if step.ctype == "" {
			step.ctype = files[k].Type
		}
	}
	step.body = append(b, body.Suffix...)
	return c.doRaw(req, step)
}

// encodePart is the file part as the broker sends it under enc (grant.EncodeBody).
func encodePart(enc string, b []byte) ([]byte, bool) {
	switch enc {
	case "":
		return b, true
	case kit.EncBase64:
		return []byte(base64.StdEncoding.EncodeToString(b)), true
	case kit.EncBase64MIME:
		s := base64.StdEncoding.EncodeToString(b)
		var w strings.Builder
		for i := 0; i < len(s); i += 76 {
			if i > 0 {
				w.WriteString("\r\n")
			}
			w.WriteString(s[i:min(len(s), i+76)])
		}
		return []byte(w.String()), true
	}
	return nil, false
}

// uploadStep is an upload's body as the Ctx sends it.
type uploadStep struct {
	body  []byte
	ctype string
	parts []uploadPart
}

// uploadPart is one staged file of an upload step.
type uploadPart struct {
	file []byte // the file part as sent
	raw  []byte // the staged bytes
	enc  string
}

// apply checks the route and sets the body; nil does nothing.
func (u *uploadStep) apply(p *kit.Prepared) error {
	if u == nil {
		return nil
	}
	if !p.Route.Upload {
		return &kit.CallError{Code: problem.Internal, Reason: "kit.Upload with a request that is not the op's upload route"}
	}
	if strings.ContainsAny(u.ctype, "\r\n\x00") {
		return &kit.CallError{Code: problem.Internal, Reason: "upload content type"}
	}
	p.Body = u.body
	p.Header.Set("Content-Type", u.ctype)
	return nil
}

var boundaryRE = regexp.MustCompile(`kelso-[0-9a-f]{32}`)

// record is the body and headers as a golden file holds them.
func (u *uploadStep) record(h map[string]string) (any, map[string]string) {
	out := map[string]string{}
	for k, v := range h {
		out[k] = boundaryRE.ReplaceAllString(v, "kelso-BOUNDARY")
	}
	body := string(u.body)
	for _, p := range u.parts {
		if p.enc == "" && isText(p.file) {
			continue
		}
		sum := sha256.Sum256(p.raw)
		mark := "<file " + hex.EncodeToString(sum[:8]) + ">"
		if p.enc != "" {
			mark = "<file " + hex.EncodeToString(sum[:8]) + " " + p.enc + ">"
		}
		body = strings.Replace(body, string(p.file), mark, 1)
	}
	return boundaryRE.ReplaceAllString(body, "kelso-BOUNDARY"), out
}

func isText(b []byte) bool {
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}
