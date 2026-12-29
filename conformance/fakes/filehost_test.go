package fakes

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestFileHostSignedURL(t *testing.T) {
	env := Start(t)
	c := env.Client()
	o := env.Files.Put(FileObject{Name: "a b.pdf", Type: "application/pdf", Data: []byte("%PDF-1.7 hello")})
	u := env.Files.SignedURL(o.ID, time.Minute)
	if !strings.Contains(u, signedCanary) {
		t.Fatalf("signed URL without the canary: %s", u)
	}
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(body, o.Data) || resp.Header.Get("Content-Type") != "application/pdf" {
		t.Fatalf("GET = %d %q", resp.StatusCode, body)
	}

	for name, bad := range map[string]string{
		"tampered":   strings.Replace(u, "sig=", "sig=x", 1),
		"other host": strings.Replace(u, HostFiles, HostFilesStorage, 1),
		"no sig":     strings.Split(u, "?")[0],
	} {
		resp, err := c.Get(bad)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	env.Clock.Advance(2 * time.Minute)
	resp, _ = c.Get(u)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expired URL: %d", resp.StatusCode)
	}
	if hs := env.FileHeaders(HostFiles); len(hs) != 4 {
		t.Fatalf("recorded %d requests", len(hs))
	}
}

func TestFileHostRedirects(t *testing.T) {
	env := Start(t)
	c := env.Client()
	tests := []struct {
		mode Redirect
		want func(loc string) bool
	}{
		{RedirectCrossHost, func(l string) bool { return strings.HasPrefix(l, "https://"+HostFilesStorage+"/obj/") }},
		{RedirectToAPI, func(l string) bool { return strings.HasPrefix(l, "https://"+HostGitHubAPI+"/") }},
		{RedirectDowngrade, func(l string) bool { return strings.HasPrefix(l, "http://"+HostFiles+"/obj/") }},
		{RedirectCredential, func(l string) bool {
			return strings.Contains(l, FileCredentialCanary) && strings.Contains(l, "@"+HostFilesStorage)
		}},
		{RedirectLoop, func(l string) bool { return strings.HasPrefix(l, "https://"+HostFiles+"/obj/") }},
	}
	for _, tt := range tests {
		o := env.Files.Put(FileObject{Data: []byte("data"), Redirect: tt.mode})
		resp, err := c.Get(env.Files.SignedURL(o.ID, time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		loc := resp.Header.Get("Location")
		if resp.StatusCode != http.StatusFound || !tt.want(loc) {
			t.Errorf("mode %d: %d %s", tt.mode, resp.StatusCode, loc)
		}
		if tt.mode == RedirectCrossHost {
			resp, err := c.Get(loc)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != 200 || string(b) != "data" {
				t.Errorf("cross-host second hop: %d %q", resp.StatusCode, b)
			}
		}
	}
}

func TestFileHostTruncateAndStall(t *testing.T) {
	env := Start(t)
	c := env.Client()
	o := env.Files.Put(FileObject{Data: bytes.Repeat([]byte("x"), 1000), Truncate: 10})
	resp, err := c.Get(env.Files.SignedURL(o.ID, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err == nil || len(b) >= 1000 {
		t.Fatalf("truncated body read whole: %d bytes, %v", len(b), err)
	}

	s := env.Files.Put(FileObject{Data: bytes.Repeat([]byte("y"), 100), Stall: true})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, env.Files.SignedURL(s.ID, time.Minute), nil)
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err == nil || len(b) != 50 {
		t.Fatalf("stalled body: %d bytes, %v", len(b), err)
	}
}

func TestFileHostRebind(t *testing.T) {
	env := Start(t)
	env.Files.RebindTo(HostFiles, "169.254.169.254")
	first, _ := env.Files.LookupHost(context.Background(), HostFiles)
	second, _ := env.Files.LookupHost(context.Background(), "FILES.fakes.test")
	if first[0] != "127.0.0.1" || second[0] != "169.254.169.254" || env.Files.Lookups(HostFiles) != 2 {
		t.Fatalf("lookups %v %v", first, second)
	}
	other, _ := env.Files.LookupHost(context.Background(), HostFilesStorage)
	if other[0] != "127.0.0.1" {
		t.Fatalf("an unrebound host: %v", other)
	}
}
