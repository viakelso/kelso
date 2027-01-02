package state

import (
	"maps"
	"slices"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

func inputKeys(connector string) []string {
	switch connector {
	case "mail":
		return mailInputKeys
	case "mattermost", "gitlab":
		return []string{"host"}
	}
	return nil
}

// serverComesLater reports a personal connection of a managed pool's store that names no server yet. The person types it
// with their token or password on the staged path, where the host's admission decides, and no other way brings a credential into
// such a store. Until then the record names a server that can't exist and sets nothing else, so nothing can be sent.
func (s *State) serverComesLater(rec brokerlocal.ConnectionRecord) bool {
	open := map[string]string{"host": brokerlocal.ServerNotChosen}
	if rec.Connector == "mail" {
		open = map[string]string{"imap_host": brokerlocal.ServerNotChosen, "login": brokerlocal.ServerNotChosen}
	}
	return s.SealedStagingSupported() && rec.Scope == brokerlocal.ScopePersonal && len(inputKeys(rec.Connector)) > 0 && maps.Equal(rec.Config, open)
}

func sameServerAuth(a, b brokerlocal.ConnectionRecord) bool {
	return a.Config["host"] == b.Config["host"] && a.Config["tls_pin"] == b.Config["tls_pin"] && slices.Equal(a.Servers(brokerlocal.SlotDefault, nil), b.Servers(brokerlocal.SlotDefault, nil))
}

func (s *State) serverInputRecord(before brokerlocal.ConnectionRecord, m manifest.Manifest, reconnect string, in *brokerv1.StagingInput) (brokerlocal.ConnectionRecord, error) {
	candidate := before
	candidate.Config = maps.Clone(before.Config)
	if candidate.Config == nil {
		candidate.Config = map[string]string{}
	}
	delete(candidate.Config, "host")
	for key, value := range in.Config {
		if key != "host" {
			return candidate, refuse("input_invalid", "")
		}
		candidate.Config[key] = value
	}
	var target brokerlocal.ConnectionRecord
	if reconnect != "" {
		var exists bool
		var err error
		target, exists, err = s.Record(reconnect)
		if err != nil {
			return candidate, err
		}
		if !exists || target.Connector != before.Connector || target.Major != before.Major || target.Owner != before.Owner || target.Scope != brokerlocal.ScopePersonal || target.Status != brokerlocal.StatusActive {
			return candidate, refuse("access_ended", "")
		}
		delete(candidate.Config, "tls_pin")
		if pin := target.Config["tls_pin"]; pin != "" {
			candidate.Config["tls_pin"] = pin
		}
	}
	var err error
	candidate.Fence, err = manifest.ResolveFence(m, candidate.Config)
	if err != nil {
		return candidate, refuse("input_invalid", "")
	}
	if before.Account != "" && !sameServerAuth(before, candidate) || reconnect != "" && !sameServerAuth(target, candidate) {
		return candidate, refuse("server_changed", "create a new connection to use another server")
	}
	return candidate, nil
}
