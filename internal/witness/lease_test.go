package witness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func leaseKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func signLease(priv ed25519.PrivateKey, id, reason string, issued time.Time, window time.Duration) model.WitnessMaintenanceLease {
	l := model.WitnessMaintenanceLease{ID: id, Reason: reason, IssuedAt: issued.UTC(), ExpiresAt: issued.Add(window).UTC()}
	l.SignatureEd25519 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, LeasePayload(l)))
	return l
}

func TestLeasePayloadIsCanonical(t *testing.T) {
	l := model.WitnessMaintenanceLease{
		ID: "mnt_aaaaaaaaaaaaaaaa", Reason: "switch to new host",
		IssuedAt: time.Unix(1700000000, 0), ExpiresAt: time.Unix(1700000900, 0),
	}
	want := "LATTICE-WITNESS-LEASE-V1\nmnt_aaaaaaaaaaaaaaaa\n1700000000\n1700000900\nswitch to new host"
	if got := string(LeasePayload(l)); got != want {
		t.Fatalf("payload = %q, want %q", got, want)
	}
}

func TestVerifyLease(t *testing.T) {
	pub, priv := leaseKeys(t)
	otherPub, _ := leaseKeys(t)
	issued := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	good := signLease(priv, "mnt_aaaaaaaaaaaaaaaa", "db failover", issued, 20*time.Minute)
	if err := VerifyLease(pub, good); err != nil {
		t.Fatalf("good lease refused: %v", err)
	}
	hexSig := good
	raw, _ := base64.StdEncoding.DecodeString(good.SignatureEd25519)
	hexSig.SignatureEd25519 = hex.EncodeToString(raw)
	if err := VerifyLease(pub, hexSig); err != nil {
		t.Fatalf("hex signature refused: %v", err)
	}

	tooLong := signLease(priv, "mnt_bbbbbbbbbbbbbbbb", "x", issued, 31*time.Minute)
	tampered := good
	tampered.ExpiresAt = good.ExpiresAt.Add(5 * time.Minute)
	backwards := signLease(priv, "mnt_cccccccccccccccc", "x", issued, -time.Minute)
	multiline := signLease(priv, "mnt_dddddddddddddddd", "a\nb", issued, time.Minute)
	for name, tc := range map[string]struct {
		pub   ed25519.PublicKey
		lease model.WitnessMaintenanceLease
	}{
		"over 30 minutes":  {pub, tooLong},
		"tampered expiry":  {pub, tampered},
		"expires first":    {pub, backwards},
		"multiline reason": {pub, multiline},
		"other key":        {otherPub, good},
		"no key":           {nil, good},
	} {
		if err := VerifyLease(tc.pub, tc.lease); err == nil {
			t.Errorf("%s: lease verified", name)
		}
	}
}

func TestParseLeasePublicKeyAcceptsHexAndBase64(t *testing.T) {
	pub, _ := leaseKeys(t)
	for _, s := range []string{hex.EncodeToString(pub), base64.StdEncoding.EncodeToString(pub), base64.RawURLEncoding.EncodeToString(pub)} {
		got, err := ParseLeasePublicKey(s)
		if err != nil || !got.Equal(pub) {
			t.Fatalf("ParseLeasePublicKey(%q) = %v, %v", s, got, err)
		}
	}
	if _, err := ParseLeasePublicKey("not-a-key"); err == nil {
		t.Fatal("garbage key accepted")
	}
}

// leaseScenario is a scenario whose prober also returns a lease, as the
// HTTP prober does when /readyz carries one.
type leaseProber struct {
	fakeProber
	lease *model.WitnessMaintenanceLease
}

func (p *leaseProber) HealthLease(ctx context.Context, u string) (bool, string, *model.WitnessMaintenanceLease) {
	ok, detail := p.Health(ctx, u)
	return ok, detail, p.lease
}

func newLeaseScenario(t *testing.T, pub ed25519.PublicKey) (*scenario, *leaseProber) {
	t.Helper()
	s := &scenario{t: t, cfg: testConfig(), sha: "sha-a", now: time.Date(2026, 10, 3, 3, 0, 0, 0, time.UTC)}
	s.cfg.LeasePublicKey = base64.StdEncoding.EncodeToString(pub)
	s.cfg.LeaseFile = filepath.Join(t.TempDir(), "witness-lease.json")
	p := &leaseProber{fakeProber: fakeProber{s}}
	s.w = New(s.cfg, s.sha, s.saved, p, fakePusher{s}, func() time.Time { return s.now }, func(st State) error {
		s.saved = st
		s.saves++
		return nil
	})
	s.w.mono = func() time.Duration { return s.mono }
	s.w.logf = func(string, ...any) {}
	return s, p
}

// A lease the control plane published while it was up holds the critical
// page for its window, sends one passive notice instead, and the first check
// after it expires pages as usual.
func TestActiveLeaseSuppressesDownPushAndResumesAtExpiry(t *testing.T) {
	pub, priv := leaseKeys(t)
	s, p := newLeaseScenario(t, pub)
	lease := signLease(priv, "mnt_aaaaaaaaaaaaaaaa", "planned host move", s.now, 10*time.Minute)
	p.lease = &lease
	s.run(2, cpUp)
	p.lease = nil // the control plane goes down and stops sending it
	// 18 failed checks = 9 minutes, well past the 3 minute hold.
	s.run(17, cpDown)
	s.wantPushes(PushMaintenance)
	if got := s.pushes[0]; got.Level != "passive" || !strings.Contains(got.Body, "mnt_aaaaaaaaaaaaaaaa") || !strings.Contains(got.Body, "planned host move") {
		t.Fatalf("maintenance notice = %+v", got)
	}
	if s.saved.Alerted {
		t.Fatal("the maintenance notice set the down alert")
	}
	// The check at 10 minutes is at ExpiresAt: the lease no longer covers it.
	s.run(1, cpDown)
	s.wantPushes(PushMaintenance, PushDown)
	if s.pushes[1].Level != "critical" || !s.saved.Alerted || s.saved.MaintenanceLease != nil {
		t.Fatalf("after expiry: push %+v state %+v", s.pushes[1], s.saved)
	}
}

func TestLeaseFromLocalFileSurvivesRestart(t *testing.T) {
	pub, priv := leaseKeys(t)
	s, _ := newLeaseScenario(t, pub)
	lease := signLease(priv, "mnt_bbbbbbbbbbbbbbbb", "kernel upgrade", s.now, 15*time.Minute)
	data, _ := json.Marshal(lease)
	if err := os.WriteFile(s.cfg.LeaseFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s.run(10, cpDown)
	s.wantPushes(PushMaintenance)
	// The file is removed and the witness restarts inside the window: the
	// lease kept in the state still holds the page, and no second notice.
	if err := os.Remove(s.cfg.LeaseFile); err != nil {
		t.Fatal(err)
	}
	saved := s.saved
	s.w = New(s.cfg, s.sha, saved, fakeProber{s}, fakePusher{s}, func() time.Time { return s.now }, func(st State) error { s.saved = st; return nil })
	s.w.mono = func() time.Duration { return s.mono }
	s.w.logf = func(string, ...any) {}
	s.run(8, cpDown)
	s.wantPushes(PushMaintenance)
	// 15 minutes after issue the page goes out.
	s.run(12, cpDown)
	s.wantPushes(PushMaintenance, PushDown)
}

func TestLeaseIgnoredWithoutKeyOrWithBadSignature(t *testing.T) {
	pub, _ := leaseKeys(t)
	_, forger := leaseKeys(t)
	s, p := newLeaseScenario(t, pub)
	forged := signLease(forger, "mnt_cccccccccccccccc", "forged", s.now, 20*time.Minute)
	p.lease = &forged
	s.run(8, cpDown)
	s.wantPushes(PushDown)

	// No configured key: even a well-formed lease is ignored.
	plain := newScenario(t)
	plain.saved.MaintenanceLease = &forged
	plain.start()
	plain.run(8, cpDown)
	plain.wantPushes(PushDown)
}

func TestHTTPProberReadsLeaseFromHeaderAndBody(t *testing.T) {
	_, priv := leaseKeys(t)
	lease := signLease(priv, "mnt_dddddddddddddddd", "r", time.Now(), time.Minute)
	raw, _ := json.Marshal(lease)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/header":
			w.Header().Set(LeaseHeader, base64.StdEncoding.EncodeToString(raw))
			w.WriteHeader(http.StatusOK)
		case "/body":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"error","witness_lease":` + string(raw) + `}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	p := NewHTTPProber()
	if ok, _, got := p.HealthLease(context.Background(), srv.URL+"/header"); !ok || got == nil || got.ID != lease.ID {
		t.Fatalf("header lease = %v %+v", ok, got)
	}
	if ok, detail, got := p.HealthLease(context.Background(), srv.URL+"/body"); ok || detail != "http 503" || got == nil || got.ID != lease.ID {
		t.Fatalf("body lease = %v %q %+v", ok, detail, got)
	}
	if _, _, got := p.HealthLease(context.Background(), srv.URL+"/none"); got != nil {
		t.Fatalf("no lease = %+v", got)
	}
}

func TestConfigRefusesMalformedLeaseKey(t *testing.T) {
	cfg := testConfig()
	cfg.LeasePublicKey = "nope"
	if err := cfg.Validate(); err == nil {
		t.Fatal("malformed lease_pubkey accepted")
	}
	cfg.LeasePublicKey = ""
	cfg.LeaseFile = "relative.json"
	if err := cfg.Validate(); err == nil {
		t.Fatal("relative lease_file accepted")
	}
}
