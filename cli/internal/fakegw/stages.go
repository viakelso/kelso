package fakegw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/url"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// StagedFile is a file the fake gateway staged (POST /v1/stages).
type StagedFile struct {
	ID, Name, Type string
	Data           []byte
}

// CreateStage records the staged bytes and answers their facts.
func (g *Gateway) CreateStage(_ context.Context, req gen.CreateStageRequestObject) (gen.CreateStageResponseObject, error) {
	b, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	name := req.Params.KelsoFileName
	if rest, ok := strings.CutPrefix(name, "UTF-8''"); ok {
		if name, err = url.PathUnescape(rest); err != nil {
			return nil, err
		}
	}
	g.mu.Lock()
	id := "stg_" + strings.Repeat("a", 25) + string(rune('b'+len(g.Staged)%25)) // stg_aaa…b, …c, …
	g.Staged = append(g.Staged, StagedFile{ID: id, Name: name, Data: b})
	g.mu.Unlock()
	sum := sha256.Sum256(b)
	typ := "application/octet-stream"
	if strings.HasSuffix(name, ".txt") {
		typ = "text/plain"
	}
	return gen.CreateStage201JSONResponse{Stage: id, Name: name, Size: int64(len(b)), Sha256: hex.EncodeToString(sum[:]),
		Type: typ, Class: gen.StageClassText, ExpiresAt: g.now().Add(30 * time.Minute)}, nil
}
