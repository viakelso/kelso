package outbound

import (
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6455 fixes SHA-1 for Sec-WebSocket-Accept; it is no security check here
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/netguard"
)

// This file is the outbound side of the broker's streams (23 Near real time): a long-poll request
// held up to MaxHold, and a WebSocket upgrade. Both run steps 10 and 11 as Do does: the URL inside the slot's
// fence, every address of the host checked by the SSRF guard, the credential injected per the manifest's auth spec
// (or none, for a socket URL that carries its own single-use ticket), no redirect followed. Errors never carry the
// URL, its query or the credential.

// MaxHold is the longest a held (long-poll) request may wait for its answer (a manifest's long-poll timeout_s is at
// most 60 s).
const MaxHold = 60 * time.Second

// holdMargin is how much longer than the held time the transport waits for response headers.
const holdMargin = 15 * time.Second

// wsGUID is RFC 6455's key suffix for Sec-WebSocket-Accept.
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// streamTransports are the transports of stream requests: held requests wait longer for headers than calls do, and
// upgrades speak HTTP/1.1 only (a WebSocket upgrade has no HTTP/2 form here) and are never pooled.
type streamTransports struct {
	hold    *http.Transport
	upgrade *http.Transport
	live    *http.Transport
}

// liveWindow is how much of one response a service can send ahead while nobody reads. The ordinary HTTP/2 window of
// 4 MiB would let every tool call that waits for a person hold that much.
const liveWindow = 256 << 10

func newStreamTransports(c Config) streamTransports {
	hold := transport(c)
	hold.ResponseHeaderTimeout = MaxHold + holdMargin
	up := netguard.NewTransport(c.Dialer)
	up.TLSClientConfig = &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	up.ForceAttemptHTTP2 = false
	up.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	up.DisableCompression = true
	up.DisableKeepAlives = true
	live := transport(c)
	live.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: liveWindow}
	return streamTransports{hold: hold, upgrade: up, live: live}
}

// Hold performs a long-poll request: Do, but the service may hold the answer up to wait (at most MaxHold). The
// caller's context bounds the whole call.
func (o *Outbound) Hold(ctx context.Context, c verify.Call, wait time.Duration) (*verify.Response, error) {
	if wait <= 0 || wait > MaxHold {
		return nil, fail(grant.RefusalUpstreamError, false, "hold time out of range")
	}
	ctx, cancel := context.WithTimeout(ctx, wait+holdMargin)
	defer cancel()
	return o.do(ctx, c, o.streams.hold)
}

// Upgraded is an open WebSocket connection: Conn carries the frames after the 101 answer. Injected lists the
// secret values the upgrade request carried (none of its own for a ticket URL) and every other secret value of the
// connection, for the leak scan of every message; the caller clears them when the stream ends.
type Upgraded struct {
	Conn     io.ReadWriteCloser
	Injected [][]byte
}

// UpgradeError is a WebSocket upgrade the service answered with another status than 101. It carries the status
// only.
type UpgradeError struct{ Status int }

func (e *UpgradeError) Error() string {
	return "outbound: websocket upgrade answered " + strconv.Itoa(e.Status)
}

// Upgrade opens a WebSocket for a stream that passed the broker's stream checks: c.URL is the socket's https form
// (the caller maps wss to https, so the fence's prefix rule applies to it as to any URL), c.Method is GET. With
// withCredential the slot's credential goes into the upgrade request per the manifest's auth spec, as for a call; without
// it the request carries no credential (a URL with a single-use ticket). Redirects are never followed. Errors are
// *verify.OutboundError (steps 10 and 11) or *UpgradeError (a refused upgrade, wrapped in an OutboundError with code
// upstream_error); none names the URL.
func (o *Outbound) Upgrade(ctx context.Context, c verify.Call, withCredential bool) (*Upgraded, error) {
	if c.Manifest == nil || c.Method != http.MethodGet {
		return nil, fail(grant.RefusalUpstreamError, false, "not a websocket upgrade")
	}
	t, err := netguard.ParseURL(c.URL)
	if err != nil || !brokerlocal.InFence(c.Record.Fence[c.Slot], t) {
		return nil, fail(grant.RefusalFenceViolation, false, "url outside the slot's fence")
	}
	if err := o.checkRecordHost(ctx, c.Record, c.Slot, t); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.String(), nil)
	if err != nil {
		return nil, fail(grant.RefusalUpstreamError, false, "request")
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("User-Agent", o.c.userAgent())
	var injected [][]byte
	kind := ""
	if withCredential {
		cred, err := o.credential(ctx, c)
		if err != nil {
			return nil, credentialFailure(err)
		}
		kind = typedToken(cred.Kind, cred.Variant, cred.Generation)
		injected, err = attachVariant(req, c.Manifest.Manifest, cred)
		cred.Secret.Clear()
		if err != nil {
			return nil, err
		}
	} else if err := o.permitSlot(ctx, c); err != nil {
		return nil, err
	}
	client := &http.Client{Transport: o.tokenTransport(c.Record.Connector, kind, o.streams.upgrade), CheckRedirect: func(*http.Request, []*http.Request) error {
		return netguard.ErrRedirect // a socket URL is never followed elsewhere
	}}
	resp, err := client.Do(req)
	if err != nil {
		clearAll(injected)
		return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true, Err: classify(err)}
	}
	sum := sha1.Sum([]byte(key + wsGUID)) //nolint:gosec // G401: RFC 6455
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if resp.StatusCode != http.StatusSwitchingProtocols || !ok ||
		resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		_ = resp.Body.Close()
		clearAll(injected)
		status := resp.StatusCode
		if status == http.StatusSwitchingProtocols {
			status = 0 // a 101 without a valid accept key is no WebSocket
		}
		return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true, Err: &UpgradeError{Status: status}}
	}
	injected = append(injected, o.connectionSecrets(ctx, c.Record.ID, injected)...)
	return &Upgraded{Conn: rwc, Injected: injected}, nil
}

func clearAll(secrets [][]byte) {
	for _, s := range secrets {
		clear(s)
	}
}

// UpgradeStatus returns the status of a refused upgrade in err (0 when err is not one).
func UpgradeStatus(err error) int {
	var ue *UpgradeError
	if errors.As(err, &ue) {
		return ue.Status
	}
	return 0
}
