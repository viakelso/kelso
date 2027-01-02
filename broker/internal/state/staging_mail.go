package state

import (
	"context"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	embedded "viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

var mailInputKeys = []string{"imap_host", "imap_port", "imap_tls", "smtp_host", "smtp_port", "smtp_tls", "login"}

// typedSender is the key of the address to send from, if the person typed one. Without one the connection keeps what it has.
func typedSender(connector string, config map[string]string) []string {
	if _, ok := config[mailwire.ConfigFrom]; ok && connector == "mail" {
		return []string{mailwire.ConfigFrom}
	}
	return nil
}

func (s *State) inputStagePolicy(expected brokerlocal.ConnectionRecord, m manifest.Manifest, admission func() error) store.StagePolicy {
	return func(tx *store.Tx, rec brokerlocal.ConnectionRecord, activate bool) (brokerlocal.ConnectionRecord, error) {
		if admission != nil {
			if err := admission(); err != nil {
				return rec, err
			}
		}
		if rec.Connector == "mail" && !sameMailAuth(m, expected, rec) {
			return rec, refuse(grant.RefusalBindingMismatch, "")
		}
		if (rec.Connector == "mattermost" || rec.Connector == "gitlab") && !sameServerAuth(expected, rec) {
			return rec, refuse("server_changed", "create a new connection to use another server")
		}
		return s.StagingPolicy(tx, rec, activate)
	}
}

func (s *State) mailInputRecord(before brokerlocal.ConnectionRecord, m manifest.Manifest, bindingReconnect string, in *brokerv1.StagingInput) (brokerlocal.ConnectionRecord, error) {
	candidate := before
	candidate.Config = maps.Clone(before.Config)
	if candidate.Config == nil {
		candidate.Config = map[string]string{}
	}
	for _, key := range mailInputKeys {
		delete(candidate.Config, key)
	}
	for key, value := range in.Config {
		if !slices.Contains(mailInputKeys, key) && key != mailwire.ConfigFrom {
			return candidate, refuse("input_invalid", "")
		}
		candidate.Config[key] = value
	}
	var target brokerlocal.ConnectionRecord
	if bindingReconnect != "" {
		var exists bool
		var err error
		target, exists, err = s.Record(bindingReconnect)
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
	if login, ok := manifest.ConfigValue(m, candidate.Config, "login"); !ok || login == "" {
		return candidate, refuse("input_invalid", "")
	}
	// The address to send from, where the login is none. Signing in again leaves the connection's own as it is.
	if from, ok := in.Config[mailwire.ConfigFrom]; ok {
		if bindingReconnect != "" && from != target.Config[mailwire.ConfigFrom] {
			return candidate, refuse(grant.RefusalBindingMismatch, "")
		}
		if bindingReconnect == "" && mailwire.CheckAddress(from) != nil {
			return candidate, refuse("input_invalid", "")
		}
	}
	for _, key := range []string{"imap_tls", "smtp_tls"} {
		value, _ := manifest.ConfigValue(m, candidate.Config, key)
		if value != "implicit" && value != "starttls" {
			return candidate, refuse("input_invalid", "")
		}
	}
	if before.Account != "" && !sameMailAuth(m, before, candidate) || bindingReconnect != "" && !sameMailAuth(m, target, candidate) {
		return candidate, refuse(grant.RefusalBindingMismatch, "")
	}
	return candidate, nil
}

func sameMailAuth(m manifest.Manifest, before, after brokerlocal.ConnectionRecord) bool {
	if !slices.Equal(before.Servers(brokerlocal.SlotDefault, nil), after.Servers(brokerlocal.SlotDefault, nil)) {
		return false
	}
	for _, key := range append(slices.Clone(mailInputKeys), "tls_pin") {
		a, _ := manifest.ConfigValue(m, before.Config, key)
		b, _ := manifest.ConfigValue(m, after.Config, key)
		if a != b {
			return false
		}
	}
	return true
}

func (s *State) inputAdmission(rec brokerlocal.ConnectionRecord) (map[string]bool, error) {
	l, err := s.HostList()
	if err != nil {
		return nil, err
	}
	proof := map[string]bool{}
	for _, entry := range rec.Fence[brokerlocal.SlotDefault] {
		port := uint16(443)
		if entry.Port != nil {
			port = *entry.Port
		}
		if rec.Connector == "mail" {
			if err := brokerlocal.ValidateMailFenceEntry(entry); err != nil {
				return nil, refuse("input_invalid", "")
			}
		} else if entry.Scheme != "https" || port != 443 {
			return nil, refuse("input_invalid", "")
		}
		origin := entry.Scheme + "://" + net.JoinHostPort(entry.Host, strconv.Itoa(int(port)))
		allowed, private := l.AdmitsSignIn(rec.Connector, origin)
		if !allowed {
			return nil, refuse("destination_not_admitted", "")
		}
		proof[origin] = private
	}
	if len(proof) == 0 {
		return nil, refuse("destination_not_admitted", "")
	}
	return proof, nil
}

// checkInput keeps DNS outside the state/store locks. The returned local-only check can run in a committing
// transaction, so removal of a private exception while the service was being probed also wins there.
func (s *State) checkInput(ctx context.Context, rec brokerlocal.ConnectionRecord) (func() error, error) {
	if len(inputKeys(rec.Connector)) == 0 {
		return nil, nil
	}
	if s.checkInputServers == nil {
		return nil, refuse(grant.RefusalStagingUnsupported, "")
	}
	proof, err := s.inputAdmission(rec)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := s.checkInputServers(ctx, rec); err != nil {
		return nil, err
	}
	check := func() error {
		current, err := s.inputAdmission(rec)
		if err != nil {
			return err
		}
		if !maps.Equal(proof, current) {
			return refuse("destination_not_admitted", "")
		}
		return nil
	}
	return check, check()
}

func mailProvider(m manifest.Manifest, config map[string]string) string {
	login, _ := manifest.ConfigValue(m, config, "login")
	_, domain, ok := strings.Cut(login, "@")
	if !ok || strings.Contains(domain, "@") {
		return ""
	}
	rows, err := embedded.MailProviders()
	if err != nil {
		return ""
	}
	for _, row := range rows {
		if row.PasswordUnavailable || !slices.Contains(row.Domains, strings.ToLower(domain)) {
			continue
		}
		matches := true
		for _, key := range []string{"imap_host", "imap_port", "imap_tls"} {
			value, _ := manifest.ConfigValue(m, config, key)
			matches = matches && value == row.Config[key]
		}
		if host, _ := manifest.ConfigValue(m, config, "smtp_host"); host != "" {
			for _, key := range []string{"smtp_host", "smtp_port", "smtp_tls"} {
				value, _ := manifest.ConfigValue(m, config, key)
				matches = matches && value == row.Config[key]
			}
		}
		if matches {
			return row.ID
		}
	}
	return ""
}
