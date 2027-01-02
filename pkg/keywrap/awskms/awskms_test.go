package awskms_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/keywrap/awskms"
	"viakelso.com/kelso/pkg/keywrap/awskms/awskmstest"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

var _ localfile.Sealer = (*awskms.Client)(nil)

// The signatures come from Amazon's SDK (aws-sdk-go-v2, aws/signer/v4) for the same requests: with a wrong one KMS refuses
// every request, which no fake of ours would notice.
func TestSignatureIsAmazons(t *testing.T) {
	for _, c := range []struct{ host, token, want string }{
		{"kms.eu-central-1.amazonaws.com", "session/token+example==", "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, " +
			"Signature=264c9467ba1c8b3fc10fe4c162c91d1d7aaeeeb6e96301b3c65ad32854ebaec9"},
		{"127.0.0.1:8443", "", "SignedHeaders=content-type;host;x-amz-date;x-amz-target, " +
			"Signature=bf6136565ff40ea5e5a3eff3d91db30b00cf4d84f4d583702f61593a9ecb6ff8"},
	} {
		r, err := http.NewRequest(http.MethodPost, "https://"+c.host+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/x-amz-json-1.1")
		r.Header.Set("X-Amz-Target", "TrentService.Decrypt")
		awskms.Sign(r, []byte(`{"KeyId":"k"}`), awskms.Credentials{ID: "AKIDEXAMPLE", Secret: "example-not-a-key", Token: c.token},
			"eu-central-1", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
		want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260102/eu-central-1/kms/aws4_request, " + c.want
		if got := r.Header.Get("Authorization"); got != want {
			t.Errorf("%s:\n got %s\nwant %s", c.host, got, want)
		}
	}
}

func client(t *testing.T, key string, o awskms.Options) *awskms.Client {
	t.Helper()
	c, err := awskms.New(key, o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The context is bound: what was sealed for one program or file doesn't open as another's.
func TestContextIsBound(t *testing.T) {
	awskmstest.Start(t)
	ctx := context.Background()
	c := client(t, awskmstest.GatewayKey, awskms.Options{})
	ct, err := c.Encrypt(ctx, []byte("data key"), map[string]string{"role": "gateway"})
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := c.Decrypt(ctx, ct, map[string]string{"role": "gateway"}); err != nil || string(pt) != "data key" {
		t.Fatalf("%q %v", pt, err)
	}
	var refused *awskms.Error
	if _, err := c.Decrypt(ctx, ct, map[string]string{"role": "broker"}); !errors.As(err, &refused) || refused.Type != "InvalidCiphertextException" {
		t.Fatalf("another context: %v", err)
	}
	if _, err := client(t, awskmstest.BrokerKey, awskms.Options{}).Decrypt(ctx, ct, map[string]string{"role": "gateway"}); err == nil {
		t.Fatal("another key opened it")
	}
}

// What may pass is tried again and announced once; a refusal ends at once, since a wrong permission doesn't heal by waiting.
func TestPatience(t *testing.T) {
	f := awskmstest.Start(t)
	ctx := context.Background()
	waits := 0
	c := client(t, awskmstest.GatewayKey, awskms.Options{Patience: time.Minute, Waiting: func(error) { waits++ }})
	f.Fail(awskmstest.Failure{Status: 400, Type: "ThrottlingException"}, awskmstest.Failure{Status: 500, Type: "KMSInternalException"})
	if _, err := c.Encrypt(ctx, []byte("x"), nil); err != nil || waits != 1 || len(f.Calls()) != 3 {
		t.Fatalf("%v, %d notices, %d calls", err, waits, len(f.Calls()))
	}
	f.Disable(awskmstest.GatewayKey, true)
	before := len(f.Calls())
	var refused *awskms.Error
	if _, err := c.Encrypt(ctx, []byte("x"), nil); !errors.As(err, &refused) || refused.Type != "DisabledException" || len(f.Calls()) != before+1 {
		t.Fatalf("%v after %d calls", err, len(f.Calls())-before)
	}
	f.Disable(awskmstest.GatewayKey, false)
	f.Fail(awskmstest.Failure{Status: 503, Type: "KMSInternalException"})
	if _, err := client(t, awskmstest.GatewayKey, awskms.Options{}).Encrypt(ctx, []byte("x"), nil); err == nil {
		t.Fatal("went on without patience")
	}
}

// Errors name KMS's error and nothing of the request, the credentials or the message, which names account and role.
func TestErrorsHoldNoSecret(t *testing.T) {
	f := awskmstest.Start(t)
	secrets := append(f.Secrets(), "canary-data-key", "assumed-role")
	c := client(t, awskmstest.GatewayKey, awskms.Options{})
	check := func(err error) {
		t.Helper()
		if err == nil {
			t.Fatal("no error")
		}
		for _, s := range secrets {
			if strings.Contains(err.Error(), s) {
				t.Fatalf("error holds a secret or the message: %v", err)
			}
		}
	}
	for _, x := range []awskmstest.Failure{{Status: 400, Type: "AccessDeniedException"}, {Status: 400, Type: "canary-data-key"}, {Status: 503, Type: ""}} {
		f.Fail(x)
		_, err := c.Encrypt(context.Background(), []byte("canary-data-key"), nil)
		check(err)
	}
	f.NoRole()
	_, err := c.Encrypt(context.Background(), []byte("canary-data-key"), nil)
	check(err)
}

// A container's credentials come before the instance's, with the token from the file as it is now.
func TestContainerCredentials(t *testing.T) {
	f := awskmstest.Start(t)
	s := f.Secrets()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := "first"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != want {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"AccessKeyId":"AKIDEXAMPLE","SecretAccessKey":"` + s[0] + `","Token":"` + s[1] + `"}`))
	}))
	defer srv.Close()
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", srv.URL+"/v1/credentials")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", token)
	f.NoRole() // or the instance's would do
	c := client(t, awskmstest.GatewayKey, awskms.Options{})
	if _, err := c.Encrypt(context.Background(), []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	want = "second"
	if err := os.WriteFile(token, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Encrypt(context.Background(), []byte("x"), nil); err != nil {
		t.Fatalf("after the token changed: %v", err)
	}
}

// Settings that would send the data key or the credentials in the clear over a network are refused, and so is an alias.
func TestRefusedSettings(t *testing.T) {
	for _, arn := range []string{"", "alias/kelso", "arn:aws:kms:eu-central-1:111122223333:alias/kelso", "00000000-0000-4000-8000-00000000000a",
		"arn:aws:kms:evil.example/:111122223333:key/1", "arn:aws:s3:eu-central-1:111122223333:key/1"} {
		if _, err := awskms.New(arn, awskms.Options{}); !errors.Is(err, awskms.ErrKeyARN) {
			t.Errorf("key %q: %v", arn, err)
		}
	}
	for _, c := range []struct{ name, value string }{
		{awskms.Endpoint, "http://kms.example"}, {awskms.Endpoint, "http://10.0.0.1"}, {awskms.Endpoint, "https://kms.example/path"},
		{awskms.MetadataEndpoint, "http://10.0.0.1"}, {awskms.MetadataEndpoint, "http://metadata.example"},
		{"AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://10.0.0.1/x"}, {"AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://credentials.example/x"},
		{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "@evil.example/"},
	} {
		t.Run(c.name+" "+c.value, func(t *testing.T) {
			t.Setenv(c.name, c.value)
			if _, err := awskms.New(awskmstest.GatewayKey, awskms.Options{}); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
