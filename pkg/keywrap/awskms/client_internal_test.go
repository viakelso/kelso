package awskms

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const testKey = "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-00000000000a"

// Each part of AWS has its addresses, and a request is signed for the key's region.
func TestAddressAndRegion(t *testing.T) {
	t.Setenv(Endpoint, "")
	for arn, want := range map[string][2]string{
		testKey: {"https://kms.eu-central-1.amazonaws.com/", "eu-central-1"},
		"arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/a": {"https://kms.us-gov-west-1.amazonaws.com/", "us-gov-west-1"},
		"arn:aws-cn:kms:cn-north-1:111122223333:key/a":        {"https://kms.cn-north-1.amazonaws.com.cn/", "cn-north-1"},
	} {
		c, err := New(arn, Options{})
		if err != nil || c.url.String() != want[0] || c.region != want[1] {
			t.Errorf("%s: %v %v, want %v", arn, c, err, want)
		}
	}
	if _, err := New("arn:aws-eusc:kms:eusc-de-east-1:111122223333:key/a", Options{}); !errors.Is(err, ErrPartition) {
		t.Errorf("a part of AWS whose addresses aren't known: %v", err)
	}
}

// The role's credentials travel over plain HTTP. A proxy of the machine would read them.
func TestCredentialsUseNoProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	s, err := machine()
	if err != nil {
		t.Fatal(err)
	}
	if p := s.hc.Transport.(*http.Transport).Proxy; p != nil {
		t.Fatal("the metadata service is asked through a proxy")
	}
}

// A KMS that takes the request and never answers ends one attempt, not the whole start.
func TestAnAttemptHasALimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // or the server doesn't see that the client has gone
		<-r.Context().Done()
	}))
	defer srv.Close()
	t.Setenv(Endpoint, srv.URL)
	for i, v := range []string{"AKIDEXAMPLE", "example", ""} {
		t.Setenv(CredentialVariables[i], v)
	}
	c, err := New(testKey, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c.limit <= 0 || c.limit > time.Minute {
		t.Fatalf("limit %v", c.limit)
	}
	c.limit = 50 * time.Millisecond
	if _, err := c.Encrypt(ctx, []byte("x"), nil); err == nil || ctx.Err() != nil {
		t.Fatalf("%v, %v", err, ctx.Err())
	}
}
