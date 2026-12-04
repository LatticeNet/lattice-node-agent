package witness

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/LatticeNet/lattice-sdk/model"
)

// Maintenance leases. Before planned control-plane work the operator signs a
// model.WitnessMaintenanceLease with an Ed25519 key whose public half the
// witness was given (-witness-lease-pubkey or the config's lease_pubkey). The
// witness picks the lease up from the control plane's /readyz answer (the
// X-Lattice-Witness-Lease header or the witness_lease JSON field) while it is
// still up, or from a local lease file, and keeps it in its state. While the
// lease is active the down push becomes at most one passive maintenance
// notice; the first check after ExpiresAt pages as usual. A lease is never
// longer than LeaseMaxDuration, so a stolen or forgotten one cannot silence
// the witness for more than that.

const (
	// LeasePayloadVersion opens the signed payload.
	LeasePayloadVersion = "LATTICE-WITNESS-LEASE-V1"
	// LeaseMaxDuration is the longest window a lease may cover.
	LeaseMaxDuration = 30 * time.Minute
	// LeaseHeader carries a base64 JSON lease on the /readyz answer.
	LeaseHeader = "X-Lattice-Witness-Lease"
	// DefaultLeaseFileName is the local lease file beside the state file.
	DefaultLeaseFileName = "witness-lease.json"

	// leaseClockSkew is how far ahead of this node's clock IssuedAt may be.
	leaseClockSkew = 2 * time.Minute
	maxLeaseBytes  = 4 << 10
	maxLeaseReason = 256
	maxLeaseID     = 64
)

// LeasePayload is the canonical byte string a lease's signature covers.
func LeasePayload(l model.WitnessMaintenanceLease) []byte {
	return []byte(LeasePayloadVersion + "\n" + l.ID + "\n" +
		strconv.FormatInt(l.IssuedAt.Unix(), 10) + "\n" +
		strconv.FormatInt(l.ExpiresAt.Unix(), 10) + "\n" + l.Reason)
}

// ParseLeasePublicKey reads an Ed25519 public key given as hex or base64
// (standard or URL alphabet, padded or not).
func ParseLeasePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := decodeKeyMaterial(strings.TrimSpace(s), ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("lease public key: %w", err)
	}
	return ed25519.PublicKey(raw), nil
}

func decodeKeyMaterial(s string, size int) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty")
	}
	if len(s) == 2*size {
		if raw, err := hex.DecodeString(s); err == nil {
			return raw, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(s); err == nil {
			if len(raw) != size {
				return nil, fmt.Errorf("decodes to %d bytes, want %d", len(raw), size)
			}
			return raw, nil
		}
	}
	return nil, errors.New("is neither hex nor base64")
}

// VerifyLease checks a lease's shape and signature. It says nothing about
// whether the lease is active now; see leaseActive.
func VerifyLease(pub ed25519.PublicKey, l model.WitnessMaintenanceLease) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("no lease public key")
	}
	if l.ID == "" || len(l.ID) > maxLeaseID || !oneLine(l.ID) {
		return errors.New("lease id must be one line of 1 to 64 bytes")
	}
	if len(l.Reason) > maxLeaseReason || !oneLine(l.Reason) {
		return fmt.Errorf("lease reason must be one line of at most %d bytes", maxLeaseReason)
	}
	if l.IssuedAt.IsZero() || l.ExpiresAt.IsZero() {
		return errors.New("lease needs issued_at and expires_at")
	}
	issued := time.Unix(l.IssuedAt.Unix(), 0).UTC()
	expires := time.Unix(l.ExpiresAt.Unix(), 0).UTC()
	window := expires.Sub(issued)
	if window <= 0 {
		return errors.New("lease expires before it is issued")
	}
	if window > LeaseMaxDuration {
		return fmt.Errorf("lease covers %s; at most %s is allowed", window, LeaseMaxDuration)
	}
	sig, err := decodeKeyMaterial(strings.TrimSpace(l.SignatureEd25519), ed25519.SignatureSize)
	if err != nil {
		return fmt.Errorf("lease signature: %w", err)
	}
	if !ed25519.Verify(pub, LeasePayload(l), sig) {
		return errors.New("lease signature does not verify")
	}
	return nil
}

func oneLine(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsAny(s, "\r\n\x00")
}

// leaseActive reports whether a lease covers now. IssuedAt may be a little
// ahead of this node's clock; ExpiresAt is never stretched.
func leaseActive(l *model.WitnessMaintenanceLease, now time.Time) bool {
	if l == nil {
		return false
	}
	issued := time.Unix(l.IssuedAt.Unix(), 0).UTC()
	expires := time.Unix(l.ExpiresAt.Unix(), 0).UTC()
	return !now.Before(issued.Add(-leaseClockSkew)) && now.Before(expires)
}

// decodeLeaseHeader reads the X-Lattice-Witness-Lease value: base64 JSON.
func decodeLeaseHeader(v string) *model.WitnessMaintenanceLease {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > maxLeaseBytes {
		return nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(v); err == nil {
			return decodeLeaseJSON(raw)
		}
	}
	return nil
}

func decodeLeaseJSON(raw []byte) *model.WitnessMaintenanceLease {
	var l model.WitnessMaintenanceLease
	if err := json.Unmarshal(raw, &l); err != nil || l.ID == "" {
		return nil
	}
	return &l
}

// decodeLeaseBody reads the witness_lease field of a JSON /readyz body.
func decodeLeaseBody(body []byte) *model.WitnessMaintenanceLease {
	var doc struct {
		Lease *model.WitnessMaintenanceLease `json:"witness_lease"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.Lease == nil || doc.Lease.ID == "" {
		return nil
	}
	return doc.Lease
}

// readLeaseFile reads the local lease file. A missing file is no lease.
func readLeaseFile(path string) (*model.WitnessMaintenanceLease, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := ReadBounded(path, maxLeaseBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	l := decodeLeaseJSON(raw)
	if l == nil {
		return nil, errors.New("lease file is not a maintenance lease")
	}
	return l, nil
}

// maintenancePush is the one passive notice an active lease allows in place
// of the down push.
func maintenancePush(cfg Config, s *State, l *model.WitnessMaintenanceLease) *Push {
	reason := l.Reason
	if reason == "" {
		reason = "no reason given"
	}
	body := fmt.Sprintf("Seen from %s: %s has not answered for about %s, inside planned maintenance %s (%s) until %s. Critical alerts are held until then and resume if it is still down after.",
		cfg.NodeName, hostOf(cfg.HealthURL), roughDuration(s.FailingFor), l.ID, reason, clock(l.ExpiresAt))
	return &Push{Kind: PushMaintenance, Title: "Lattice control plane in planned maintenance", Body: body, Level: "passive", LeaseID: l.ID}
}
