package collect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// CertTarget names one local loopback/listener TLS endpoint to handshake.
// No private key file is ever opened; the collector inspects only the peer
// leaf certificate presented on the wire.
type CertTarget struct {
	Address    string // e.g. "127.0.0.1:443" or "127.0.0.1:8443"
	ServerName string // SNI sent during ClientHello, e.g. "notes.lichenfolio.com"
}

// CertObservation is the safe public x509 metadata extracted from one handshake.
type CertObservation struct {
	Address       string    `json:"address"`
	ServerName    string    `json:"server_name,omitempty"`
	SubjectCN     string    `json:"subject_cn,omitempty"`
	IssuerCN      string    `json:"issuer_cn,omitempty"`
	DNSNames      []string  `json:"dns_names,omitempty"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	SHA256        string    `json:"sha256"`
	DaysRemaining int       `json:"days_remaining"`
}

// CertProbeFunc performs a read-only TLS handshake to target and returns its
// leaf certificate metadata. Tests inject this to avoid real network sockets.
type CertProbeFunc func(ctx context.Context, target CertTarget, now time.Time) (CertObservation, error)

// ProbeLocalTLSCert connects to target.Address over TCP, runs a TLS handshake
// with target.ServerName, and returns leaf certificate expiry and fingerprint.
// InsecureSkipVerify is intentional because the collector observes self-signed
// and internal certs too (expiry and fingerprint are reported as data, never
// used to trust traffic).
func ProbeLocalTLSCert(ctx context.Context, target CertTarget, now time.Time) (CertObservation, error) {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", target.Address)
	if err != nil {
		return CertObservation{}, fmt.Errorf("dial %s: %w", target.Address, err)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         target.ServerName,
		InsecureSkipVerify: true, // #nosec G402 -- read-only certificate observation; never sends secrets or trusts peer
		MinVersion:         tls.VersionTLS12,
	})
	defer func() { _ = tlsConn.Close() }()

	if dl, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(dl)
	} else {
		_ = tlsConn.SetDeadline(time.Now().Add(3 * time.Second))
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return CertObservation{}, fmt.Errorf("tls handshake %s (sni=%s): %w", target.Address, target.ServerName, err)
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return CertObservation{}, fmt.Errorf("no peer certificate presented by %s", target.Address)
	}
	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	dnsNames := append([]string(nil), leaf.DNSNames...)
	sort.Strings(dnsNames)
	days := int(leaf.NotAfter.Sub(now).Hours() / 24)
	return CertObservation{
		Address:       target.Address,
		ServerName:    target.ServerName,
		SubjectCN:     leaf.Subject.CommonName,
		IssuerCN:      leaf.Issuer.CommonName,
		DNSNames:      dnsNames,
		NotBefore:     leaf.NotBefore.UTC(),
		NotAfter:      leaf.NotAfter.UTC(),
		SHA256:        hex.EncodeToString(sum[:]),
		DaysRemaining: days,
	}, nil
}

// CertCollector inspects configured local TLS listeners and emits node-scoped
// `cert` entities plus `tls.cert`, `tls.not_after`, and `tls.fingerprint` facts
// into the universal fact graph without touching private keys on disk.
type CertCollector struct {
	Targets  []CertTarget
	Probe    CertProbeFunc
	Interval time.Duration
	FactTTL  time.Duration
}

func (c CertCollector) Name() string { return "certs" }

func (c CertCollector) Cadence() time.Duration {
	if c.Interval > 0 {
		return c.Interval
	}
	return 6 * time.Hour
}

func (c CertCollector) TTL() time.Duration {
	if c.FactTTL > 0 {
		return c.FactTTL
	}
	return 12 * time.Hour
}

func (c CertCollector) Collect(ctx context.Context, nodeID string, at time.Time, _ *CommandCache) (model.FactBatch, error) {
	probe := c.Probe
	if probe == nil {
		probe = ProbeLocalTLSCert
	}
	ttlSec := int(c.TTL().Seconds())
	nodeEntityID := "node:" + nodeID

	targets := append([]CertTarget(nil), c.Targets...)
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].Address != targets[j].Address {
			return targets[i].Address < targets[j].Address
		}
		return targets[i].ServerName < targets[j].ServerName
	})

	entities := make([]model.GraphEntity, 0, len(targets))
	edges := make([]model.GraphEdge, 0, len(targets))
	facts := make([]model.GraphFact, 0, len(targets)*3)
	seen := map[string]struct{}{}

	for _, t := range targets {
		pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		obs, err := probe(pctx, t, at)
		cancel()
		if err != nil {
			continue
		}
		shortFP := obs.SHA256
		if len(shortFP) > 16 {
			shortFP = shortFP[:16]
		}
		id := fmt.Sprintf("cert:%s/%s", nodeID, shortFP)
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}

		name := obs.ServerName
		if name == "" {
			name = obs.SubjectCN
		}
		if name == "" {
			name = obs.Address
		}
		entities = append(entities, model.GraphEntity{
			ID:     truncateString(id, 192),
			Kind:   "cert",
			Name:   truncateString(name, 192),
			Labels: map[string]string{
				"address": truncateString(obs.Address, 256),
			},
		})
		if obs.ServerName != "" {
			entities[len(entities)-1].Labels["sni"] = truncateString(obs.ServerName, 256)
		}
		if obs.IssuerCN != "" {
			entities[len(entities)-1].Labels["issuer"] = truncateString(obs.IssuerCN, 256)
		}
		edges = append(edges, model.GraphEdge{
			From: id,
			To:   nodeEntityID,
			Rel:  "terminates_tls",
		})

		certJSON, _ := json.Marshal(obs)
		notAfterJSON, _ := json.Marshal(obs.NotAfter.Format(time.RFC3339))
		fpJSON, _ := json.Marshal(obs.SHA256)

		facts = append(facts,
			model.GraphFact{Entity: id, Key: "tls.cert", Value: certJSON, TTLSec: ttlSec},
			model.GraphFact{Entity: id, Key: "tls.not_after", Value: notAfterJSON, TTLSec: ttlSec},
			model.GraphFact{Entity: id, Key: "tls.fingerprint", Value: fpJSON, TTLSec: ttlSec},
		)
	}

	return model.FactBatch{
		NodeID:     nodeID,
		Collector:  c.Name(),
		Schema:     model.GraphSchemaV1,
		ObservedAt: at.UTC(),
		TTLSec:     ttlSec,
		Entities:   entities,
		Edges:      edges,
		Facts:      facts,
	}, nil
}

// ParseCertTargets parses a comma-separated list of "host:port" or
// "host:port@sni" entries (e.g. "127.0.0.1:8443@notes.lichenfolio.com,127.0.0.1:443@git.roobli.org").
func ParseCertTargets(raw string) []CertTarget {
	var out []CertTarget
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		addr, sni, _ := strings.Cut(item, "@")
		addr = strings.TrimSpace(addr)
		sni = strings.TrimSpace(sni)
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil || host == "" {
			continue
		}
		if p, perr := strconv.Atoi(portStr); perr != nil || p <= 0 || p > 65535 {
			continue
		}
		out = append(out, CertTarget{Address: addr, ServerName: sni})
	}
	return out
}
