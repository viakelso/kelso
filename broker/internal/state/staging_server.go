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
