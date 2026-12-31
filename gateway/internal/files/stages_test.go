package files_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	testsecret "viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

func (e *env) stages(t *testing.T) *files.Stages {
	t.Helper()
	s, err := files.NewStages(files.StagesConfig{Tx: e.st.WithWorkspace, Keys: e.km, Wrapper: e.kw,
		Clock: e.clock, Budget: files.NewBudget(0), Issuer: gatewayIssuer})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func stagesEnv(t *testing.T) (*env, *files.Stages) {
	t.Helper()
	e := setup(t)
	return e, e.stages(t)
}

func readAll(t *testing.T, s *files.Stages, e *env, id core.StageID, call core.CallID) ([]byte, error) {
	t.Helper()
	r, err := s.Open(context.Background(), e.wsp, id, call)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func TestStageRoundTrip(t *testing.T) {
	e, s := stagesEnv(t)
	ctx := context.Background()
	// Three chunks and a bit, so the chunking and the last flag are exercised.
	body := bytes.Repeat([]byte("line of a build log\n"), (3*core.StageChunk)/20+7)
	f, err := s.Create(ctx, e.wsp, core.StageSpec{Chain: chainA, Name: "build.log", Declared: "text/plain"},
		bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if f.Size != int64(len(body)) || f.SHA256 != hex.EncodeToString(sum[:]) || f.Class != core.FileClassText ||
		f.Name != "build.log" || !strings.HasPrefix(f.Preview, "line of a build log\n") {
		t.Fatalf("facts = %+v", f)
	}
	if f.Unscanned != "" || len(f.Findings) != 0 {
		t.Fatalf("a clean log under 2 MiB is scanned and clean: %+v", f)
	}

	// Another chain, or the same chain with another DPoP key, doesn't see it.
	if _, err := s.Facts(ctx, e.wsp, f.ID, chainB, "", ""); code(err) != problem.NotFound {
		t.Fatalf("other chain: %v", err)
	}
	// Unbound, it can't be read.
	if _, err := readAll(t, s, e, f.ID, "call_1"); code(err) != problem.NotFound {
		t.Fatalf("read unbound: %v", err)
	}
	if err := s.Bind(ctx, e.wsp, f.ID, "call_1", time.Time{}); err != nil {
		t.Fatal(err)
	}
	// Binding again to the same call extends it; to another call is stage_in_use.
	if err := s.Bind(ctx, e.wsp, f.ID, "call_1", e.clock.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Bind(ctx, e.wsp, f.ID, "call_2", time.Time{}); code(err) != problem.Conflict {
		t.Fatalf("second bind: %v", err)
	}
	if _, err := s.Facts(ctx, e.wsp, f.ID, chainA, "", "call_2"); code(err) != problem.Conflict {
		t.Fatalf("facts for another call: %v", err)
	}
	got, err := readAll(t, s, e, f.ID, "call_1")
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("read: %v, %d bytes", err, len(got))
	}
	if _, err := readAll(t, s, e, f.ID, "call_2"); code(err) != problem.NotFound {
		t.Fatalf("read by another call: %v", err)
	}

	// Postgres never holds the plaintext or the name.
	for _, needle := range []string{"line of a build", "build.log"} {
		if tables := storetest.TablesContaining(t, e.db, needle); len(tables) != 0 {
			t.Fatalf("%q in plaintext in %v", needle, tables)
		}
	}

	if err := s.Delete(ctx, e.wsp, f.ID, core.StageExecuted); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Facts(ctx, e.wsp, f.ID, chainA, "", "call_1"); code(err) != problem.NotFound {
		t.Fatalf("deleted: %v", err)
	}
	if n := storetest.StageRows(t, e.db, true, ""); n != 0 {
		t.Fatalf("chunks left: %d", n)
	}
}

// Changing the staged bytes after the facts were taken (a chunk rewritten, swapped, dropped or cut) fails the read
// before its last bytes are returned.
func TestStageTamperRefused(t *testing.T) {
	cases := map[string]string{
		"chunk swapped": `UPDATE file_stage_chunks a SET ct = b.ct FROM file_stage_chunks b
			WHERE a.stage_id = b.stage_id AND a.seq = 0 AND b.seq = 1`,
		"last chunk dropped": `DELETE FROM file_stage_chunks WHERE last`,
		"ciphertext flipped": `UPDATE file_stage_chunks SET ct = set_byte(ct, 40, get_byte(ct, 40) # 1) WHERE seq = 1`,
		"facts changed":      `UPDATE file_stages SET sha256 = sha256(sha256)`,
		"size changed":       `UPDATE file_stages SET size = size - 1`,
	}
	for name, stmt := range cases {
		t.Run(name, func(t *testing.T) {
			e, s := stagesEnv(t)
			ctx := context.Background()
			body := bytes.Repeat([]byte{0xA5}, core.StageChunk+100)
			f, err := s.Create(ctx, e.wsp, core.StageSpec{Chain: chainA, Name: "blob.bin"}, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Bind(ctx, e.wsp, f.ID, "call_1", time.Time{}); err != nil {
				t.Fatal(err)
			}
			storetest.TamperStages(t, e.db, stmt)
			got, err := readAll(t, s, e, f.ID, "call_1")
			if err == nil {
				t.Fatal("tampered stage read without error")
			}
			if len(got) >= len(body) {
				t.Fatalf("returned %d bytes of a tampered stage", len(got))
			}
		})
	}
}

func TestStageChecks(t *testing.T) {
	e, s := stagesEnv(t)
	ctx := context.Background()
	create := func(name, declared string, body []byte, max int64) (core.StageFacts, error) {
		return s.Create(ctx, e.wsp, core.StageSpec{Chain: chainA, Name: name, Declared: declared, MaxBytes: max},
			bytes.NewReader(body))
	}

	// kelso's own tokens refuse the stage, in text and in binary, across a chunk boundary too.
	tok := []byte("kelso_pat_" + strings.Repeat("A", 30))
	split := append(bytes.Repeat([]byte{0}, core.StageChunk-5), tok...)
	access := testsecret.JWT("own", "at+jwt", gatewayIssuer)
	for name, b := range map[string][]byte{"text": append([]byte("token: "), tok...), "binary split": split,
		"access token in text": []byte("token: " + access + "\n"), "access token in UTF-16": utf16le("token: " + access + "\n"),
		"access token split": append(bytes.Repeat([]byte{0}, core.StageChunk-len(access)/2), access...)} {
		if _, err := create("f", "", b, 0); code(err) != problem.InvalidInput {
			t.Fatalf("%s: kelso token: %v", name, err)
		}
	}
	// Text that only names the format passes.
	if _, err := create("doc.md", "text/markdown", []byte("refresh tokens look like kelso_rt_<secret>"), 0); err != nil {
		t.Fatal(err)
	}

	// Another issuer's token is a finding like any other key.
	theirs := testsecret.JWT("theirs", "at+jwt", "https://idp.example")
	if f, err := create("their.txt", "text/plain", []byte("token: "+theirs+"\n"), 0); err != nil || len(f.Findings) == 0 || strings.Contains(f.Preview, theirs) {
		t.Fatalf("another issuer's token: %+v, %v", f, err)
	}

	// Other secrets are findings with a line, never a value, and the preview masks them.
	key := "AKIA" + "IOSFODNN7EXAMPLE"
	f, err := create("env.txt", "text/plain", []byte("a=1\nAWS_ACCESS_KEY_ID="+key+"\n"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Findings) == 0 || f.Findings[0].Line != 2 || strings.Contains(f.Preview, key) {
		t.Fatalf("findings %+v preview %q", f.Findings, f.Preview)
	}
	// PEM armour in a binary is a finding; a binary is unscanned otherwise.
	pem := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, []byte("\x00-----BEGIN RSA PRIVATE KEY-----\x00")...)
	f, err = create("a.out", "", pem, 0)
	if err != nil {
		t.Fatal(err)
	}
	if f.Unscanned != core.UnscannedBinary || len(f.Findings) != 1 || f.Findings[0].Label != "private-key" {
		t.Fatalf("binary facts %+v", f)
	}

	// The cap: nothing is kept of a file over it.
	if _, err := create("big.bin", "", make([]byte, 1001), 1000); code(err) != problem.FileTooLarge {
		t.Fatalf("over cap: %v", err)
	}
	// A name that is a path is refused.
	if _, err := create("../etc/passwd", "", []byte("x"), 0); code(err) != problem.InvalidInput {
		t.Fatalf("path name: %v", err)
	}
	// A body that fails midway keeps nothing.
	if _, err := s.Create(ctx, e.wsp, core.StageSpec{Chain: chainA, Name: "cut"},
		io.MultiReader(bytes.NewReader(make([]byte, core.StageChunk+1)), errReader{})); code(err) != problem.InvalidInput {
		t.Fatalf("cut body: %v", err)
	}
	if n := storetest.StageRows(t, e.db, false, "staging"); n != 0 {
		t.Fatalf("staging stages left: %d", n)
	}

	// The TTL: a stage past it is gone, and the sweep deletes it.
	e.clock.Advance(core.StageTTL + time.Second)
	if _, err := s.Facts(ctx, e.wsp, f.ID, chainA, "", ""); code(err) != problem.NotFound {
		t.Fatalf("expired: %v", err)
	}
	if n, err := s.Sweep(ctx, e.wsp); err != nil || n == 0 {
		t.Fatalf("sweep: %d, %v", n, err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// TestStageWorkspaceQuotaWhileGrowing: the workspace quota holds for every stored chunk, not only when a stage
// opens, so stages that opened under it can't grow past it together.
func TestStageWorkspaceQuotaWhileGrowing(t *testing.T) {
	e := setup(t)
	s, err := files.NewStages(files.StagesConfig{Tx: e.st.WithWorkspace, Keys: e.km, Wrapper: e.kw,
		Clock: e.clock, Budget: files.NewBudget(0), Quota: 3 * core.StageChunk})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	two := make([]byte, 2*core.StageChunk)
	if _, err := s.Create(ctx, e.wsp, core.StageSpec{Chain: chainA, Name: "a.bin"}, bytes.NewReader(two)); err != nil {
		t.Fatal(err)
	}
	// Another chain's stage opens (one chunk fits) but its second chunk would pass the quota.
	if _, err := s.Create(ctx, e.wsp, core.StageSpec{Chain: chainB, Name: "b.bin"}, bytes.NewReader(two)); code(err) != problem.RateLimited {
		t.Fatalf("growing past the quota: %v", err)
	}
	if n := storetest.StageRows(t, e.db, false, ""); n != 1 {
		t.Fatalf("stages left: %d, want only the first", n)
	}
}

// A stage counts at least one chunk of the workspace's quota from the start, so the quota bounds the number of open
// stages as well as their bytes, with no count of its own: three one-byte stages fill a quota of three chunks.
func TestStageQuotaCountsEachStageOneChunk(t *testing.T) {
	e := setup(t)
	s, err := files.NewStages(files.StagesConfig{Tx: e.st.WithWorkspace, Keys: e.km, Wrapper: e.kw,
		Clock: e.clock, Budget: files.NewBudget(0), Quota: 3 * core.StageChunk})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := range 3 {
		if _, err := s.Create(ctx, e.wsp, core.StageSpec{Chain: chainA, Name: "x.txt"}, strings.NewReader("x")); err != nil {
			t.Fatalf("stage %d: %v", i, err)
		}
	}
	if _, err := s.Create(ctx, e.wsp, core.StageSpec{Chain: chainB, Name: "x.txt"}, strings.NewReader("x")); code(err) != problem.RateLimited {
		t.Fatalf("a fourth stage: %v", err)
	}
	// A stage of up to one chunk grows within what it already counts.
	s2, err := files.NewStages(files.StagesConfig{Tx: e.st.WithWorkspace, Keys: e.km, Wrapper: e.kw,
		Clock: e.clock, Budget: files.NewBudget(0), Quota: 4 * core.StageChunk})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Create(ctx, e.wsp, core.StageSpec{Chain: chainA, Name: "one.bin"}, bytes.NewReader(make([]byte, core.StageChunk))); err != nil {
		t.Fatalf("one chunk in the last chunk of the quota: %v", err)
	}
}

// Concurrent stages count and store under the workspace's stage lock: however they interleave, the stages stay
// within the workspace's quota, each counting at least one chunk.
func TestStageQuotasHoldUnderConcurrency(t *testing.T) {
	e := setup(t)
	s, err := files.NewStages(files.StagesConfig{Tx: e.st.WithWorkspace, Keys: e.km, Wrapper: e.kw,
		// Memory for every concurrent stage at once, so only the quota refuses.
		Clock: e.clock, Budget: files.NewBudget(32 * (core.StageChunk + core.StageScanMax)),
		Quota: 5 * core.StageChunk})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Small files: each counts one chunk, so five fit.
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s.Create(ctx, e.wsp, core.StageSpec{Chain: chainA, Name: fmt.Sprintf("n%d.txt", i)},
				strings.NewReader("small\n"))
		}()
	}
	wg.Wait()
	if n := storetest.StageRows(t, e.db, false, ""); n != 5 {
		t.Fatalf("small stages: %d, want 5", n)
	}
	// Two-chunk stages of another workspace's size against room for five chunks: at most two pass.
	e2 := setup(t)
	s2, err := files.NewStages(files.StagesConfig{Tx: e2.st.WithWorkspace, Keys: e2.km, Wrapper: e2.kw,
		Clock: e2.clock, Budget: files.NewBudget(32 * (core.StageChunk + core.StageScanMax)), Quota: 5 * core.StageChunk})
	if err != nil {
		t.Fatal(err)
	}
	two := make([]byte, 2*core.StageChunk)
	var ok atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s2.Create(ctx, e2.wsp, core.StageSpec{Chain: chainB, Name: "b.bin"}, bytes.NewReader(two)); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := ok.Load(); got > 2 {
		t.Fatalf("%d two-chunk stages passed a quota with room for 2", got)
	}
}
