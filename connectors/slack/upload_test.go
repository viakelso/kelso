package slack

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// File uploads. The conformance suite records the three requests; these tests check what reached the
// fake: the bytes, the share, and no credential on the upload URL.

func uploadCtx(t *testing.T, env *fakes.Env) *conformance.Ctx {
	t.Helper()
	m := fileManifest(t)
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == FileUpload.ID {
			mo = o
		}
	}
	ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_t", Connector: ID},
		&conformance.Backend{Client: env.Client(), Credential: fakes.SlackBotToken}, fakes.ScriptEpoch)
	st := conformance.DefaultStage
	ctx.Staged = &st
	return ctx
}

func TestUploadSendsNoTokenToTheUploadURL(t *testing.T) {
	env := fakes.Start(t)
	ctx := uploadCtx(t, env)
	out, err := FileUpload.Invoke(ctx, json.RawMessage(`{"channel":"`+fakes.SlackGeneral+`","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`))
	if err != nil {
		t.Fatal(err)
	}
	sh := out.(Shared)
	data, done, ok := env.Slack.SlackUploadData(sh.FileID)
	if !ok || !done || string(data) != string(conformance.DefaultStage.Content) {
		t.Fatalf("upload %q done %v ok %v", data, done, ok)
	}
	var sawUpload bool
	for _, r := range env.Requests(fakes.HostSlackFiles) {
		sawUpload = true
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Fatalf("a credential reached %s%s", r.Host, r.Path)
		}
	}
	if !sawUpload {
		t.Fatal("no upload step reached the files host")
	}
}

func TestUploadURLPath(t *testing.T) {
	for raw, want := range map[string]string{
		"https://files.slack.com/upload/v1/CwABAAAAXAoAAZnKg": "/v1/CwABAAAAXAoAAZnKg",
		"https://files.slack.com/upload/v1/abc?x=1":           "",
		"https://files.slack.com/upload/v1/":                  "",
		"https://files.slack.com/upload/v1/a/b":               "",
		"https://files.slack.com/upload/v2/abc":               "",
		"https://files.slack.com/files-pri/T1-F1/download/x":  "",
		"http://files.slack.com/upload/v1/abc":                "",
		"https://evil.example/upload/v1/abc":                  "",
		"https://files.slack.com.evil.example/upload/v1/abc":  "",
		"https://user@files.slack.com/upload/v1/abc":          "",
		"https://files.slack.com:8443/upload/v1/abc":          "",
		"https://files.slack.com/upload/v1/abc#frag":          "",
		"https://files.slack.com/upload/v1/%2e%2e":            "/v1/%2e%2e",
	} {
		got, ok := uploadURLPath(raw)
		if got != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", raw, got, ok, want)
		}
	}
}

// stepFails answers every request to host with status, or cuts it when status is 0.
type stepFails struct {
	base   http.RoundTripper
	host   string
	status int
}

func (s stepFails) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Hostname() != s.host {
		return s.base.RoundTrip(r)
	}
	if s.status == 0 {
		return nil, errors.New("cut")
	}
	return &http.Response{StatusCode: s.status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// Until files.completeUploadExternal nothing is shared, so a failure to send the bytes says so (kit.NotDone): the
// gateway would otherwise make it unknown_outcome and send the caller to look for a file that isn't there.
func TestFailedBytesStepIsNotDone(t *testing.T) {
	for _, status := range []int{0, http.StatusServiceUnavailable} {
		env := fakes.Start(t)
		b := &conformance.Backend{Client: &http.Client{Transport: stepFails{env.Client().Transport, fakes.HostSlackFiles, status}},
			Credential: fakes.SlackBotToken}
		m := fileManifest(t)
		for _, op := range []kit.AnyOp{FileUpload, FilesUpload} {
			id := op.Definition().ID
			i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == id })
			ctx := conformance.NewCtx(t.Context(), m, m.Ops[i], kit.Connection{ID: "con_t", Connector: ID}, b, fakes.ScriptEpoch)
			in := `{"channel":"` + fakes.SlackGeneral + `","file":{"stage":"` + conformance.StageID(0) + `"}}`
			st := conformance.DefaultStage
			if ctx.Staged = &st; id == FilesUpload.ID {
				ctx.Staged, ctx.StagedFiles = nil, []*conformance.StagedFile{&st}
				in = `{"channel":"` + fakes.SlackGeneral + `","files":[{"stage":"` + conformance.StageID(0) + `"}]}`
			}
			if _, err := op.Invoke(ctx, json.RawMessage(in)); !kit.IsNotDone(err) {
				t.Errorf("%s, status %d: %v isn't marked as not done", id, status, err)
			}
		}
		for _, r := range env.Requests(fakes.HostSlack) {
			if strings.HasSuffix(r.Path, "/files.completeUploadExternal") {
				t.Errorf("status %d: the file was shared", status)
			}
		}
	}
}

// addressFails answers every files.getUploadURLExternal but the first with a 503.
type addressFails struct {
	base  http.RoundTripper
	asked *int
}

func (a addressFails) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/files.getUploadURLExternal") {
		if *a.asked++; *a.asked > 1 {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
		}
	}
	return a.base.RoundTrip(r)
}

// With several files the address of the next one is asked for after the first one's bytes went out: still nothing shared.
func TestFailedNextAddressIsNotDone(t *testing.T) {
	env, asked, m := fakes.Start(t), 0, fileManifest(t)
	b := &conformance.Backend{Client: &http.Client{Transport: addressFails{env.Client().Transport, &asked}}, Credential: fakes.SlackBotToken}
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == FilesUpload.ID })
	ctx := conformance.NewCtx(t.Context(), m, m.Ops[i], kit.Connection{ID: "con_t", Connector: ID}, b, fakes.ScriptEpoch)
	one, two := conformance.DefaultStage, conformance.DefaultStage
	ctx.StagedFiles = []*conformance.StagedFile{&one, &two}
	_, err := FilesUpload.Invoke(ctx, json.RawMessage(`{"channel":"`+fakes.SlackGeneral+`","files":[{"stage":"`+
		conformance.StageID(0)+`"},{"stage":"`+conformance.StageID(1)+`"}]}`))
	if !kit.IsNotDone(err) || asked != 2 {
		t.Fatalf("%v after %d addresses isn't marked as not done", err, asked)
	}
}
