package managed

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	_ "image/jpeg" // Operator-supplied logos are decoded, then served only as our PNG.
	"image/png"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// ConnectSettings are host-controlled settings, not choices a product can send in a session.
// An empty list offers nothing; deadlines are constants, not settings.
type ConnectSettings struct {
	ReturnURLs []string `json:"return_urls"`
	Connectors []string `json:"connectors"`
	Name       string   `json:"name"`
	Accent     string   `json:"accent,omitempty"`
	Privacy    string   `json:"privacy,omitempty"`
	Support    string   `json:"support,omitempty"`
	Logo       []byte   `json:"logo,omitempty"` // re-encoded PNG, served locally
}

var accentColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func httpsAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && !strings.Contains(s, "#") && u.Opaque == ""
}

// ConnectSettings reads the operator's settings; absent settings mean no permitted return address or connector.
func (r *Registry) ConnectSettings(ctx context.Context, app core.AppID) (out ConnectSettings, err error) {
	err = r.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) error {
		raw, e := q.ManagingAppConnectSettings(ctx, string(app))
		if store.IsNotFound(e) {
			return nil
		}
		if e != nil {
			return e
		}
		return json.Unmarshal(raw, &out)
	})
	return out, err
}

// SetConnectSettings replaces settings from the host. It cannot be reached through a management route.
// Bounds on logo decoding protect the host from decompression bombs, not the number of people a product may serve.
func (r *Registry) SetConnectSettings(ctx context.Context, app core.AppID, in ConnectSettings) error {
	if !validName(in.Name) || in.Accent != "" && !accentColor.MatchString(in.Accent) {
		return invalid("connect settings: name or accent")
	}
	for _, s := range in.ReturnURLs {
		if !httpsAddress(s) {
			return invalid("connect settings: exact HTTPS return addresses without credentials or fragments required")
		}
	}
	for _, s := range []string{in.Privacy, in.Support} {
		if s == "" {
			continue
		}
		u, err := url.Parse(s)
		web := err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Opaque == ""
		mail := err == nil && s == in.Support && u.Scheme == "mailto" && u.Opaque != "" && !strings.ContainsAny(u.Opaque, "\r\n")
		if !web && !mail {
			return invalid("connect settings: privacy and support must be web links; support can also be mailto")
		}
	}
	for _, s := range in.Connectors {
		if !slices.Contains(r.cfg.Connectors, s) {
			return invalid("connect settings: unknown connector")
		}
	}
	if len(in.Logo) > 0 {
		if len(in.Logo) > 1<<20 {
			return invalid("connect settings: logo too large")
		}
		c, format, err := image.DecodeConfig(bytes.NewReader(in.Logo))
		if err != nil || format != "png" && format != "jpeg" || c.Width < 1 || c.Height < 1 || c.Width > 1024 || c.Height > 1024 {
			return invalid("connect settings: logo must be a PNG or JPEG up to 1024 by 1024")
		}
		im, _, err := image.Decode(bytes.NewReader(in.Logo))
		if err != nil {
			return invalid("connect settings: invalid logo")
		}
		var b bytes.Buffer
		if err = png.Encode(&b, im); err != nil {
			return err
		}
		in.Logo = b.Bytes()
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return r.tx(ctx, func(q *identitydb.Queries, _ time.Time) (*core.AuditEntry, error) {
		if _, e := q.GetManagingAppForUpdate(ctx, string(app)); e != nil {
			return nil, e
		}
		if e := q.SetManagingAppConnectSettings(ctx, string(app), raw); e != nil {
			return nil, e
		}
		// Return addresses and image bytes need no copy in the append-only log.
		return &core.AuditEntry{Event: "managing_app.connect_changed", Fields: map[string]any{"app": string(app)}}, nil
	})
}
