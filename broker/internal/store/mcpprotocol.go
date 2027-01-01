package store

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

var bucketMCPProtocols = []byte("mcp_protocols")

type mcpProtocol struct {
	V        uint   `cbor:"v"`
	Endpoint string `cbor:"endpoint"`
	Protocol string `cbor:"protocol"`
	Learned  int64  `cbor:"learned,omitempty"`
}

func mcpProtocolKey(con, server, endpoint string) ([]byte, error) {
	if con == "" || len(con) > 256 || len(server) > 256 || strings.ContainsRune(con+server, 0) || endpoint == "" || len(endpoint) > 4096 {
		return nil, fmt.Errorf("%w: MCP protocol binding", ErrInvalid)
	}
	return []byte(con + "\x00" + server), nil
}

func validMCPVersion(version string) bool {
	d, err := time.Parse("2006-01-02", version)
	return err == nil && d.Format("2006-01-02") == version
}

// MCPProtocol is the protocol learned for this server of the connection. A changed endpoint is not the same server.
// A cache miss is empty; it is not permission to send a request without learning a version.
func (s *Store) MCPProtocol(con, server, endpoint string) (string, error) {
	key, err := mcpProtocolKey(con, server, endpoint)
	if err != nil {
		return "", err
	}
	var version string
	err = s.View(func(t *Tx) error {
		b := t.tx.Bucket(bucketMCPProtocols).Get(key)
		if b == nil {
			return nil
		}
		var r mcpProtocol
		if dcbor.Unmarshal(b, &r) != nil || r.V != 1 || r.Endpoint == "" || !validMCPVersion(r.Protocol) {
			return nil
		}
		if r.Protocol < "2026-07-28" && (r.Learned <= 0 || s.now().Before(time.UnixMilli(r.Learned)) || s.now().Sub(time.UnixMilli(r.Learned)) >= 24*time.Hour) {
			return nil
		}
		if r.Endpoint == endpoint {
			version = r.Protocol
		}
		return nil
	})
	return version, err
}

// PutMCPProtocol remembers a learned version, replacing the former endpoint's entry for this server. It never creates
// an orphan after a connection was removed while its server was answering.
func (s *Store) PutMCPProtocol(con, server, endpoint, version string) error {
	key, err := mcpProtocolKey(con, server, endpoint)
	if err != nil {
		return err
	}
	if !validMCPVersion(version) {
		return fmt.Errorf("%w: MCP protocol version", ErrInvalid)
	}
	b, err := dcbor.Marshal(mcpProtocol{V: 1, Endpoint: endpoint, Protocol: version, Learned: s.now().UnixMilli()})
	if err != nil {
		return err
	}
	return s.Update(func(t *Tx) error {
		if _, ok, err := t.Record(con); err != nil {
			return err
		} else if !ok {
			return ErrNotFound
		}
		return t.tx.Bucket(bucketMCPProtocols).Put(key, b)
	})
}

func (t *Tx) deleteMCPProtocols(con string) error {
	prefix := []byte(con + "\x00")
	c := t.tx.Bucket(bucketMCPProtocols).Cursor()
	for k, _ := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, _ = c.Next() {
		if err := c.Delete(); err != nil {
			return err
		}
	}
	return nil
}

// ForgetMCPProtocol invalidates only this endpoint's hint. An older in-flight action cannot erase a replacement's hint.
func (s *Store) ForgetMCPProtocol(con, server, endpoint string) error {
	key, err := mcpProtocolKey(con, server, endpoint)
	if err != nil {
		return err
	}
	return s.Update(func(tx *Tx) error {
		bucket := tx.tx.Bucket(bucketMCPProtocols)
		raw := bucket.Get(key)
		if raw == nil {
			return nil
		}
		var row mcpProtocol
		if dcbor.Unmarshal(raw, &row) == nil && row.Endpoint != endpoint {
			return nil
		}
		return bucket.Delete(key)
	})
}
