package state

import (
	"errors"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Moved is why a stored credential isn't used.
type Moved = store.Moved

// files are the file hosts of rec that get a credential too. A connector the broker has no manifest of sends none.
func (s *State) files(rec brokerlocal.ConnectionRecord) brokerlocal.FileServers {
	m, ok := s.ms.Get(rec.Connector, rec.Major)
	if !ok {
		return nil
	}
	return manifest.InjectHosts(m.Manifest, rec.Config)
}

// Destination is where rec takes its credentials (brokerlocal.ConnectionRecord.Destination), its file hosts included.
func (s *State) Destination(rec brokerlocal.ConnectionRecord) []string {
	return rec.Destination(s.files(rec))
}

// CheckServers returns a *Moved if the credential c describes was typed in by a person (a token, or an OAuth app's
// secret) and its slot in rec, with the connector's file hosts, reaches a server it wasn't entered for. It refuses the
// whole credential before a request is built, also at its old servers; store.Credential.SecretFor then refuses each server
// a request names. A sign-in's tokens are not compared: a config change can't take them to another server (signInMoved),
// and a connector update that adds one keeps the sign-in.
func CheckServers(m manifest.Manifest, rec brokerlocal.ConnectionRecord, c store.CredentialMeta) error {
	return checkServers(rec, manifest.InjectHosts(m, rec.Config), c)
}

func checkServers(rec brokerlocal.ConnectionRecord, files brokerlocal.FileServers, c store.CredentialMeta) error {
	if c.Kind == store.KindOAuth2 {
		return nil
	}
	if added := rec.ServersBeyond(c.Slot, files, c.Servers); len(added) > 0 || len(c.Servers) == 0 {
		return &Moved{Slot: c.Slot, For: c.Servers, New: added}
	}
	return nil
}

// MovedCredentials says, for each stored credential of rec that isn't used because of where rec now goes, why.
func (s *State) MovedCredentials(rec brokerlocal.ConnectionRecord) []string {
	var out []string
	_ = s.st.View(func(tx *store.Tx) error {
		for _, c := range tx.Credentials(rec.ID) {
			if err := checkServers(rec, s.files(rec), c); err != nil {
				out = append(out, err.Error())
			}
		}
		return nil
	})
	return out
}

// MovedReason returns the reason of err if it is a *Moved, or the refusal the OAuth manager makes of one.
func MovedReason(err error) (string, bool) {
	if m, ok := errors.AsType[*Moved](err); ok {
		return m.Error(), true
	}
	if g, ok := errors.AsType[*grant.Error](err); ok && g.Code == grant.RefusalCredentialMoved {
		return g.Reason, true
	}
	return "", false
}

// recordServers gives each stored token and app secret without recorded servers those its connection has now. A broker
// that didn't record them stored it; from this start on they are fixed.
func (s *State) recordServers(tx *store.Tx) error {
	recs, err := tx.Records()
	if err != nil {
		return err
	}
	for _, rec := range recs {
		for _, c := range tx.Credentials(rec.ID) {
			if c.Kind == store.KindOAuth2 || len(c.Servers) > 0 {
				continue
			}
			if err := tx.RecordServers(rec.ID, c.Slot, rec.Servers(c.Slot, s.files(rec))); err != nil {
				return err
			}
		}
	}
	return nil
}
