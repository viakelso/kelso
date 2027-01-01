package oauth

import (
	"context"
	"errors"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// HostApps are the OAuth apps with which the host of a broker pool lets one workspace sign in (docs/design/37, OAuth apps). The
// workspace's store uses these and no app slot of its own. What isn't there is store.ErrNotFound.
type HostApps interface {
	// ForSignIn is the app for a new sign-in at a connector.
	ForSignIn(connector string) (store.CredentialMeta, error)
	// App is one app, also when the workspace may not use it any more.
	App(connector, client string) (store.CredentialMeta, error)
	// Use opens the secrets of an app, the present one first. An app that the workspace may not use isn't found. The caller
	// clears them.
	Use(ctx context.Context, connector, client string) ([]store.Credential, error)
	// Secrets opens them only to look for them in a service's answer, whether the workspace may use the app or not.
	Secrets(ctx context.Context, connector, client string) ([]store.Credential, error)
	// NoUse tells the host that an app is there and of no use: the service refused it (grant.RefusalOAuthClientRejected), or its
	// secret wasn't entered for the server it would go to (grant.RefusalCredentialMoved).
	NoUse(connector, client, refusal string)
}

// noApp refuses a sign-in or a renewal for which there is no app.
func (m *Manager) noApp(rec brokerlocal.ConnectionRecord, slot string) error {
	if m.c.Apps != nil {
		return refusal(grant.RefusalChangeRequired, "the host of this broker pool has no OAuth app for "+rec.Connector+
			" that this workspace may use (kelso-broker pool oauth-app)")
	}
	return refusal(grant.RefusalChangeRequired, "no OAuth app in the "+rec.AppSlot(slot)+" slot; set it on the broker host")
}

// hostApps opens the secrets of the host's app with that client id. A sign-in keeps its app: another one never takes its place.
func (m *Manager) hostApps(ctx context.Context, rec brokerlocal.ConnectionRecord, slot, client string) ([]app, error) {
	if rec.AppSlot(slot) != brokerlocal.SlotApp {
		return nil, m.noApp(rec, slot)
	}
	creds, err := m.c.Apps.Use(ctx, rec.Connector, client)
	if errors.Is(err, store.ErrNotFound) {
		return nil, m.noApp(rec, slot)
	}
	if err != nil {
		return nil, refusal(grant.RefusalStoreUnavailable, "the host of this broker pool can't open the secret of its OAuth app for "+rec.Connector+
			" (kelso-broker pool oauth-app list)")
	}
	var out []app
	for i, c := range creds {
		if moved := appServers(rec, c.Meta()); moved != nil {
			c.Secret.Clear()
			if i == 0 {
				m.c.Apps.NoUse(rec.Connector, client, grant.RefusalCredentialMoved)
				err = moved
			}
			continue
		}
		out = append(out, app{id: c.ClientID, cred: c})
	}
	if err != nil { // the present secret isn't for these servers, so the one before isn't either
		clearApps(out)
		return nil, err
	}
	return out, nil
}

func clearApps(apps []app) {
	for _, a := range apps {
		a.cred.Secret.Clear()
	}
}

// withApp makes a token request with the app of the sign-in in slot. When the service refuses the client, the host's app is tried
// once more with its secret before, which a service may still go by while the host replaces it.
func (m *Manager) withApp(ctx context.Context, rec brokerlocal.ConnectionRecord, slot, client string, post func(app) (issued, error)) (is issued, err error) {
	var apps []app
	if m.c.Apps != nil {
		apps, err = m.hostApps(ctx, rec, slot, client)
	} else {
		var a app
		a, err = m.app(ctx, rec, slot)
		apps = []app{a}
	}
	if err != nil {
		return issued{}, err
	}
	defer clearApps(apps)
	var sent []string
	for _, a := range apps {
		is, err = post(a)
		if exchangeRefusal(err) != grant.RefusalOAuthClientRejected {
			break
		}
		sent = append(sent, string(a.cred.SecretUnsent()))
	}
	if m.c.Apps != nil && len(sent) == len(apps) { // the service took none
		m.c.Apps.NoUse(rec.Connector, client, grant.RefusalOAuthClientRejected)
	}
	is.secrets = append(is.secrets, sent...) // the service got these too
	return is, err
}
