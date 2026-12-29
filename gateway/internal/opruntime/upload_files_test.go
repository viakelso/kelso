package opruntime_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Uploads of several staged files (kit.FilesField) over a stand-in connector: demo.files.send sends every file in
// one upload step (a mail with its attachments, a media group), demo.files.each one step per file (Slack's
// per-file upload URLs).

type filesIn struct {
	Item string `json:"item" doc:"Item." kelso:"target,summary,summary_safe"`
	kit.FilesField
}

type filesOut struct {
	IDs []string `json:"ids"`
}

func filesConnector() kit.Connector {
	send := &kit.Op[filesIn, filesOut]{ID: "demo.files.send", Version: 1, Title: "Send files", Summary: "Send to {item}",
		Preview: func(_ kit.Ctx, in filesIn) (kit.Preview, error) { return kit.Preview{Text: "Send to " + in.Item}, nil },
		Run: func(ctx kit.Ctx, in filesIn) (filesOut, error) {
			st, err := kit.StagesOf(ctx)
			if err != nil {
				return filesOut{}, err
			}
			var files []kit.UploadFile
			for i, f := range st {
				files = append(files, kit.UploadFile{Stage: f.ID, Gap: []byte("|gap" + string(rune('0'+i)) + "|")})
			}
			files[0].Gap = nil
			resp, err := kit.Upload(ctx, ctx.Request("POST", "/items/{item}/files", kit.Path(in.Item)),
				kit.UploadBody{Prefix: []byte("<"), Suffix: []byte(">"), ContentType: "application/x-demo", Files: files})
			if err != nil {
				return filesOut{}, err
			}
			var f struct {
				ID string `json:"id"`
			}
			if err := kit.Decode(ctx, resp, &f); err != nil {
				return filesOut{}, err
			}
			return filesOut{IDs: []string{f.ID}}, nil
		}}
	each := &kit.Op[filesIn, filesOut]{ID: "demo.files.each", Version: 1, Title: "Send files one by one", Summary: "Send to {item}",
		Preview: func(_ kit.Ctx, in filesIn) (kit.Preview, error) { return kit.Preview{Text: "Send to " + in.Item}, nil },
		Run: func(ctx kit.Ctx, in filesIn) (filesOut, error) {
			st, err := kit.StagesOf(ctx)
			if err != nil {
				return filesOut{}, err
			}
			var out filesOut
			for _, f := range st {
				resp, err := kit.Upload(ctx, ctx.Request("POST", "/items/{item}/files", kit.Path(in.Item)),
					kit.UploadBody{Files: []kit.UploadFile{{Stage: f.ID}}})
				if err != nil {
					return filesOut{}, err
				}
				var x struct {
					ID string `json:"id"`
				}
				if err := kit.Decode(ctx, resp, &x); err != nil {
					return filesOut{}, err
				}
				out.IDs = append(out.IDs, x.ID)
			}
			// A second send of the first file is refused.
			if _, err := kit.Upload(ctx, ctx.Request("POST", "/items/{item}/files", kit.Path(in.Item)),
				kit.UploadBody{Files: []kit.UploadFile{{Stage: st[0].ID}}}); err == nil {
				return filesOut{}, &kit.CallError{Code: problem.Internal, Reason: "a staged file went twice"}
			}
			return out, nil
		}}
	return kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{send, each}}
}

func filesManifest() manifest.Manifest {
	op := func(id string) manifest.Op {
		return manifest.Op{ID: id, Version: 1, Kind: manifest.KindWrite, Risk: 3, Effects: []string{"outward"},
			Wire: manifest.WireMulti, Idempotency: manifest.IdempotencyAtMostOnce,
			Transfer: &manifest.Transfer{Upload: manifest.TransferBody}, Bind: []string{"item"},
			Routes: []manifest.Route{{Method: "POST", Path: "/items/{item}/files", Upload: true}}}
	}
	return manifest.Manifest{
		ID: "demo", Version: "1.0.0", Contract: manifest.ContractVersion,
		Auth:  manifest.Auth{Variants: []manifest.AuthVariant{{ID: "token", Kind: "bearer"}}},
		Fence: map[string][]string{"default": {"https://api.demo.example/"}},
		Files: &manifest.Files{MaxUploadBytes: 1 << 20},
		Ops:   []manifest.Op{op("demo.files.send"), op("demo.files.each")},
	}
}

// multiStages holds several stages by id.
type multiStages struct {
	mu    sync.Mutex
	data  map[core.StageID][]byte
	bound []core.StageID
}

func (s *multiStages) Create(context.Context, core.WorkspaceID, core.StageSpec, io.Reader) (core.StageFacts, error) {
	panic("not used")
}

func (s *multiStages) Facts(_ context.Context, _ core.WorkspaceID, id core.StageID, _ core.Chain, _ string, _ core.CallID) (core.StageFacts, error) {
	b, ok := s.data[id]
	if !ok {
		return core.StageFacts{}, kelso.New(problem.NotFound, "stage")
	}
	sum := sha256.Sum256(b)
	return core.StageFacts{ID: id, Name: string(id) + ".bin", Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:]),
		Type: "application/octet-stream", Class: core.FileClassBinary, Unscanned: core.UnscannedBinary,
		ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (s *multiStages) Bind(_ context.Context, _ core.WorkspaceID, id core.StageID, _ core.CallID, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bound = append(s.bound, id)
	return nil
}

func (s *multiStages) Open(_ context.Context, _ core.WorkspaceID, id core.StageID, _ core.CallID) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(s.data[id])), nil
}

func (s *multiStages) Delete(context.Context, core.WorkspaceID, core.StageID, core.StageDeleteReason) error {
	return nil
}

type filesEnv struct {
	rt     *opruntime.Runtime
	cat    *catalog.Catalog
	up     *uploadRouter
	stages *multiStages
	gpub   ed25519.PublicKey
}

var filesData = map[core.StageID][]byte{
	"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa": []byte("first file"),
	"stg_bbbbbbbbbbbbbbbbbbbbbbbbbb": bytes.Repeat([]byte{0xb}, 3000),
	"stg_cccccccccccccccccccccccccc": []byte("third"),
}

const filesInput = `{"item":"I1","files":[{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},{"stage":"stg_bbbbbbbbbbbbbbbbbbbbbbbbbb"},{"stage":"stg_cccccccccccccccccccccccccc"}]}`

func newFilesEnv(t *testing.T, protocol uint32) *filesEnv {
	t.Helper()
	reg, err := catalog.NewRegistry(catalog.Source{Connector: filesConnector(), Manifest: filesManifest()})
	if err != nil {
		t.Fatal(err)
	}
	cs := conns{{Ref: core.ConnectionRef{ID: "con_demo", Label: "demo", Connector: "demo", Scope: "shared"},
		Major: 1, Status: catalog.StatusActive}}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	e := &filesEnv{up: &uploadRouter{protocol: protocol}, stages: &multiStages{data: filesData}, gpub: gpub}
	e.rt, err = opruntime.New(opruntime.Config{Registry: reg, Connections: cs, Router: &fakes.BrokerRouter{Broker: "brk_1"},
		Signer: signer{"key_g", gpriv}, Issuer: "https://gw.test", Cursors: keyOf(make([]byte, 32)), Approvals: &countingApprovals{},
		Uploads: &opruntime.Uploads{Stages: e.stages, Router: e.up,
			JKT: func(context.Context, core.Principal) (string, error) { return "", nil }}})
	if err != nil {
		t.Fatal(err)
	}
	e.cat = catalog.New(reg, cs, nil)
	return e
}

func (e *filesEnv) call(t *testing.T, opID, in string) (core.Descriptor, core.RunResult, error) {
	t.Helper()
	ctx := core.WithCall(context.Background(), "call_files")
	def, op, err := e.cat.Resolve(ctx, reader, "demo", opID, 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := e.rt.Describe(ctx, reader, def, op, json.RawMessage(in))
	if err != nil {
		return d, core.RunResult{}, err
	}
	filled, err := opruntime.FillStageSHA(json.RawMessage(in), d.File.Staged())
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.rt.Run(ctx, core.RunRequest{Call: "call_files", Descriptor: d, Def: def, Op: op,
		Decision: core.Decision{Outcome: core.OutcomeAllow}, Input: filled, DH: [32]byte{7}})
	return d, res, err
}

// One step of three files: the descriptor names them all, the grant's up pins each file and gap in order, and the
// body is the prefix, the files with their gaps and the suffix.
func TestUploadFilesOneStep(t *testing.T) {
	e := newFilesEnv(t, grant.UploadFilesProtocol)
	d, res, err := e.call(t, "demo.files.send", filesInput)
	if err != nil {
		t.Fatal(err)
	}
	if st := d.File.Staged(); len(st) != 3 || d.File.Name != "3 files" || *d.File.Size != 10+3000+5 ||
		d.File.Class != string(core.FileClassBinary) {
		t.Fatalf("descriptor file %+v", d.File)
	}
	if len(e.up.reqs) != 1 || string(res.Output) != `{"ids":["F9"]}` {
		t.Fatalf("steps %d output %s", len(e.up.reqs), res.Output)
	}
	ks := grant.Keyset{V: 1, Wsp: "wsp_t", Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}}
	g, err := grant.Verify(e.up.reqs[0].Exec.GetGrant(), ks)
	if err != nil {
		t.Fatal(err)
	}
	up := g.Act.Up
	if up == nil || strings.Join(up.Stages(), ",") != "stg_aaaaaaaaaaaaaaaaaaaaaaaaaa,stg_bbbbbbbbbbbbbbbbbbbbbbbbbb,stg_cccccccccccccccccccccccccc" {
		t.Fatalf("up %+v", up)
	}
	want := "<first file|gap1|" + string(filesData["stg_bbbbbbbbbbbbbbbbbbbbbbbbbb"]) + "|gap2|third>"
	if string(e.up.bodies[0]) != want || up.BodySize() != uint64(len(want)) {
		t.Fatalf("body %q", e.up.bodies[0])
	}
	if len(e.stages.bound) != 3 {
		t.Fatalf("bound %v", e.stages.bound)
	}
}

// One step per file: each grant pins its own file, and a staged file goes at most once per call.
func TestUploadFilesStepEach(t *testing.T) {
	e := newFilesEnv(t, grant.UploadProtocol)
	_, res, err := e.call(t, "demo.files.each", filesInput)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.up.reqs) != 3 || string(res.Output) != `{"ids":["F9","F9","F9"]}` {
		t.Fatalf("steps %d output %s", len(e.up.reqs), res.Output)
	}
	for i, id := range []core.StageID{"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa", "stg_bbbbbbbbbbbbbbbbbbbbbbbbbb", "stg_cccccccccccccccccccccccccc"} {
		if !bytes.Equal(e.up.bodies[i], filesData[id]) {
			t.Fatalf("step %d body %q", i, e.up.bodies[i])
		}
	}
}

// A broker without several files per step gets no such grant; a stage named twice and a missing one are refused.
func TestUploadFilesRefusals(t *testing.T) {
	e := newFilesEnv(t, grant.UploadPartsProtocol)
	if _, _, err := e.call(t, "demo.files.send", filesInput); kelso.CodeOf(err) != problem.BrokerUpgradeNeeded {
		t.Fatalf("an old broker: %v", err)
	}
	if len(e.up.reqs) != 0 {
		t.Fatal("sent to an old broker")
	}
	twice := `{"item":"I1","files":[{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}]}`
	if _, _, err := e.call(t, "demo.files.send", twice); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("a stage twice: %v", err)
	}
	if _, _, err := e.call(t, "demo.files.send", `{"item":"I1","files":[]}`); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("no files: %v", err)
	}
	unknown := `{"item":"I1","files":[{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},{"stage":"stg_zzzzzzzzzzzzzzzzzzzzzzzzzz"}]}`
	if _, _, err := e.call(t, "demo.files.send", unknown); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("an unknown stage: %v", err)
	}
}

// An upload of more files than MaxRequests, one step per file: the run's request cap grows with the files the op
// declares writes for (kit.RequestCap), so the call isn't cut part way with some files sent.
func TestUploadFilesStepEachPastMaxRequests(t *testing.T) {
	e := newFilesEnv(t, grant.UploadProtocol)
	n := opruntime.MaxRequests + 10
	data := map[core.StageID][]byte{}
	refs := make([]string, n)
	for i := range n {
		id := core.StageID("stg_" + strings.Repeat("d", 24) + string(rune('a'+i/26)) + string(rune('a'+i%26)))
		data[id] = []byte(fmt.Sprintf("file %d", i))
		refs[i] = `{"stage":"` + string(id) + `"}`
	}
	e.stages.data = data
	_, res, err := e.call(t, "demo.files.each", `{"item":"I1","files":[`+strings.Join(refs, ",")+`]}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.up.reqs) != n || strings.Count(string(res.Output), "F9") != n {
		t.Fatalf("steps %d output %s", len(e.up.reqs), res.Output)
	}
}
