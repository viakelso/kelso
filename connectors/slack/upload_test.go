package slack

import (
	"encoding/json"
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
