package collect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// Server-identical graph identifier/label regexes (lattice-server/internal/graph/store.go)
// so collector tests catch any malformed ID before it hits production.
var (
	testGraphIdentRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,191}$`)
	testGraphKindRe     = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	testGraphLabelKeyRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// assertValidGraphBatch applies the server's limits to what the server reads,
// which is the batch after JSON: one item over a limit refuses the whole batch.
func assertValidGraphBatch(t *testing.T, batch model.FactBatch) {
	t.Helper()
	raw, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	batch = model.FactBatch{}
	if err := json.Unmarshal(raw, &batch); err != nil {
		t.Fatal(err)
	}
	if len(batch.Entities) > 512 || len(batch.Edges) > 1024 || len(batch.Facts) > 2048 {
		t.Fatalf("%d entities, %d edges, %d facts exceed the server's limits", len(batch.Entities), len(batch.Edges), len(batch.Facts))
	}
	for _, e := range batch.Entities {
		if !testGraphIdentRe.MatchString(e.ID) {
			t.Fatalf("entity ID %q violates server identRe", e.ID)
		}
		if !testGraphKindRe.MatchString(e.Kind) {
			t.Fatalf("entity kind %q violates server kindRe", e.Kind)
		}
		if len(e.Name) > 192 {
			t.Fatalf("entity %q name exceeds 192 bytes", e.ID)
		}
		for k, v := range e.Labels {
			if !testGraphLabelKeyRe.MatchString(k) || len(v) > 256 {
				t.Fatalf("entity %q label %q=%q invalid", e.ID, k, v)
			}
		}
	}
	for _, ed := range batch.Edges {
		if !testGraphIdentRe.MatchString(ed.From) || !testGraphIdentRe.MatchString(ed.To) {
			t.Fatalf("edge %+v has invalid endpoint ID", ed)
		}
		for k, v := range ed.Attrs {
			if !testGraphLabelKeyRe.MatchString(k) || len(v) > 256 {
				t.Fatalf("edge %+v attr %q=%q invalid", ed, k, v)
			}
		}
	}
	for _, f := range batch.Facts {
		if !testGraphIdentRe.MatchString(f.Entity) {
			t.Fatalf("fact entity %q violates server identRe", f.Entity)
		}
		if len(f.Value) > 16<<10 {
			t.Fatalf("%s of %s is %d bytes", f.Key, f.Entity, len(f.Value))
		}
	}
}

const sampleNginxRelayConfig = `
upstream xhttp_v2 { server 127.0.0.1:18082; keepalive 64; }

server {
    listen 8880;
    server_name hk.example.internal;

    location /secret-xhttp-path-token-1 {
        proxy_pass http://127.0.0.1:18080;
        proxy_set_header Authorization "Bearer SUPER_SECRET_MUST_NOT_LEAK";
    }

    location /assets/secret-token-2/chunk { if ($cookie_sid = "") { return 404; } proxy_pass http://xhttp_v2; include /etc/nginx/xhttp-proxy.inc; }

    location /remote {
        proxy_pass https://198.51.100.10:443;
    }
}
`

const sampleRealmConfig = `
[[endpoints]]
listen = "0.0.0.0:3433"
remote = "127.0.0.1:18080"

[[endpoints]]
listen = "0.0.0.0:3434"
remote = "203.0.113.50:3434"
`

func TestParseNginxAndRealmProxyEdges(t *testing.T) {
	edges := ParseNginxProxyEdges([]byte(sampleNginxRelayConfig))
	if len(edges) != 3 {
		t.Fatalf("expected 3 nginx edges, got %d: %+v", len(edges), edges)
	}
	raw, _ := json.Marshal(edges)
	for _, forbidden := range []string{"SUPER_SECRET_MUST_NOT_LEAK", "secret-xhttp-path-token-1", "secret-token-2"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("sensitive string %q leaked into parsed nginx edges: %s", forbidden, raw)
		}
	}
	var found18080, found18082, foundRemote bool
	for _, e := range edges {
		if e.Path != "" {
			t.Fatalf("expected location path omitted from parsed edge, got %+v", e)
		}
		if e.TargetHost == "127.0.0.1" && e.TargetPort == 18080 && e.SourceAddr == "8880" && e.ServerName == "hk.example.internal" {
			found18080 = true
		}
		if e.TargetHost == "127.0.0.1" && e.TargetPort == 18082 && e.SourceAddr == "8880" {
			found18082 = true
		}
		if e.TargetHost == "198.51.100.10" && e.TargetPort == 443 {
			foundRemote = true
		}
	}
	if !found18080 || !found18082 || !foundRemote {
		t.Fatalf("missing expected nginx edges (18080=%v 18082=%v remote=%v): %+v", found18080, found18082, foundRemote, edges)
	}

	realmEdges := ParseRealmForwardEdges([]byte(sampleRealmConfig))
	if len(realmEdges) != 2 || realmEdges[0].TargetPort != 18080 || realmEdges[1].TargetHost != "203.0.113.50" {
		t.Fatalf("realm edges mismatch: %+v", realmEdges)
	}
}

func TestCertCollectorHandshakesLocalTLSListener(t *testing.T) {
	// Spin up an ephemeral local TLS listener with a self-signed cert.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "notes.lichenfolio.com"},
		DNSNames:     []string{"notes.lichenfolio.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(45 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()

	targets := ParseCertTargets(ln.Addr().String() + "@notes.lichenfolio.com,invalid-entry")
	if len(targets) != 1 || targets[0].ServerName != "notes.lichenfolio.com" {
		t.Fatalf("ParseCertTargets mismatch: %+v", targets)
	}

	col := CertCollector{Targets: targets}
	batch, err := col.Collect(context.Background(), "node-eb-wee", now, nil)
	if err != nil {
		t.Fatalf("CertCollector.Collect: %v", err)
	}
	if len(batch.Entities) != 1 || batch.Entities[0].Kind != "cert" || !strings.HasPrefix(batch.Entities[0].ID, "cert:node-eb-wee/") {
		t.Fatalf("unexpected cert entities: %+v", batch.Entities)
	}
	if len(batch.Edges) != 1 || batch.Edges[0].Rel != "terminates_tls" || batch.Edges[0].To != "node:node-eb-wee" {
		t.Fatalf("unexpected cert edges: %+v", batch.Edges)
	}
	if len(batch.Facts) != 3 {
		t.Fatalf("expected 3 cert facts (tls.cert, tls.not_after, tls.fingerprint), got %d", len(batch.Facts))
	}
}
