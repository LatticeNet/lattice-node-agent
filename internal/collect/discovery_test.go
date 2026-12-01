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
	"errors"
	"math/big"
	"net"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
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

func assertValidGraphBatch(t *testing.T, batch model.FactBatch) {
	t.Helper()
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

func TestServiceCollectorSharesSSCacheAndLinksNginxToXray(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var ssCalls atomic.Int32
	ssOut := `tcp   LISTEN 0      511    0.0.0.0:8880       0.0.0.0:*    users:(("nginx",pid=912,fd=6))
	 skmem:(r0,rb131072,t0,tb16384,f0,w0,o0,bl0,d0)
tcp   LISTEN 0      4096 127.0.0.1:18080      0.0.0.0:*    users:(("xray",pid=1104,fd=8))
	 skmem:(r0,rb131072,t0,tb16384,f0,w0,o0,bl0,d0)
tcp   LISTEN 0      4096 127.0.0.1:18082      0.0.0.0:*    users:(("xray",pid=1104,fd=9))
	 skmem:(r0,rb131072,t0,tb16384,f0,w0,o0,bl0,d0)
udp   UNCONN 0      0            *:37443            *:*    users:(("sing-box",pid=1821,fd=12))
	 skmem:(r0,rb16777216,t0,tb16777216,f0,w0,o0,bl0,d0)
`
	runner := func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "ss" {
			ssCalls.Add(1)
			return []byte(ssOut), nil
		}
		return nil, errors.New("unexpected")
	}

	svcCol := ServiceCollector{
		NginxConfigGlob: []string{"/etc/nginx/sites-enabled/*"},
		RealmConfigGlob: []string{"/etc/realm/*.toml"},
		Glob: func(pat string) ([]string, error) {
			if strings.Contains(pat, "nginx") {
				return []string{"/etc/nginx/sites-enabled/relay.conf"}, nil
			}
			return nil, nil
		},
		ReadFile: func(path string) ([]byte, error) {
			if path == "/etc/nginx/sites-enabled/relay.conf" {
				return []byte(sampleNginxRelayConfig), nil
			}
			return nil, os.ErrNotExist
		},
		ReadProc: func(pid int) ProcessInfo {
			switch pid {
			case 912:
				return ProcessInfo{PID: 912, Comm: "nginx", Exe: "/usr/sbin/nginx"}
			case 1104:
				return ProcessInfo{PID: 1104, Comm: "xray", Exe: "/usr/local/bin/xray"}
			case 1821:
				return ProcessInfo{PID: 1821, Comm: "sing-box", Exe: "/usr/local/bin/sing-box"}
			default:
				return ProcessInfo{PID: pid}
			}
		},
	}

	// Run sockmem + services in one scheduler tick: ss must execute ONLY ONCE.
	sched := NewScheduler(SchedulerOptions{
		NodeID: "node-gomami-hk",
		Now:    func() time.Time { return now },
		Runner: runner,
		Collectors: []Collector{
			SockMemCollector{},
			svcCol,
		},
	})
	results := sched.Tick(context.Background(), false)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if ssCalls.Load() != 1 {
		t.Fatalf("expected shared CommandCache to run ss once across sockmem+services, ran %d times", ssCalls.Load())
	}

	sockBatch := results[0].Batch
	assertValidGraphBatch(t, sockBatch)
	var foundWildcardListener bool
	for _, e := range sockBatch.Entities {
		if e.ID == "listener:node-gomami-hk/udp/any/37443/sing-box" {
			foundWildcardListener = true
		}
	}
	if !foundWildcardListener {
		t.Fatalf("expected wildcard *:37443 sanitized to listener:node-gomami-hk/udp/any/37443/sing-box, got %+v", sockBatch.Entities)
	}

	svcBatch := results[1].Batch
	assertValidGraphBatch(t, svcBatch)
	if rawSvc, _ := json.Marshal(svcBatch); strings.Contains(string(rawSvc), "secret-token-2") || strings.Contains(string(rawSvc), "secret-xhttp-path-token-1") {
		t.Fatalf("XHTTP location path leaked into service FactBatch: %s", rawSvc)
	}
	if len(svcBatch.Entities) != 3 {
		t.Fatalf("expected 3 service entities (nginx, sing-box, xray), got %+v", svcBatch.Entities)
	}
	proxyEdgePorts := map[string]bool{}
	for _, ed := range svcBatch.Edges {
		if ed.Rel == "proxies_to" && ed.From == "service:node-gomami-hk/nginx" && ed.To == "service:node-gomami-hk/xray" {
			if _, hasPath := ed.Attrs["path"]; hasPath {
				t.Fatalf("proxies_to edge must not carry location path attr: %+v", ed)
			}
			proxyEdgePorts[ed.Attrs["target_port"]] = true
		}
	}
	if !proxyEdgePorts["18080"] || !proxyEdgePorts["18082"] {
		t.Fatalf("expected nginx -> xray proxies_to edges for ports 18080 and 18082, got %+v", svcBatch.Edges)
	}
}

func TestNginxCrossFileAndMultilineUpstreamsAndSanitizedListeners(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 5, 0, 0, time.UTC)
	ssOut := `tcp   LISTEN 0      128    [fe80::1%eth0]:53      [::]:*       users:(("systemd-resolve",pid=101,fd=5))
	 skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d0)
tcp   LISTEN 0      511    0.0.0.0:80             0.0.0.0:*    users:(("nginx",pid=202,fd=6))
	 skmem:(r0,rb131072,t0,tb16384,f0,w0,o0,bl0,d0)
tcp   LISTEN 0      4096   127.0.0.1:18082        0.0.0.0:*    users:(("xray",pid=303,fd=7))
	 skmem:(r0,rb131072,t0,tb16384,f0,w0,o0,bl0,d0)
udp   UNCONN 0      0      *:37443                *:*          users:(("sing-box",pid=404,fd=8))
	 skmem:(r0,rb16777216,t0,tb16777216,f0,w0,o0,bl0,d1)
`
	files := map[string][]byte{
		"/etc/nginx/conf.d/upstreams.conf": []byte(`
upstream xhttp_pool {
    server 127.0.0.1:18082 weight=5;
    server unix:/run/ignored.sock;
    keepalive 64;
}
`),
		"/etc/nginx/sites-enabled/default": []byte(`
server {
    listen 80 default_server;
    location /top-secret-path { proxy_pass http://xhttp_pool; }
}
`),
	}
	runner := func(_ context.Context, _ string, _ ...string) ([]byte, error) { return []byte(ssOut), nil }
	svcCol := ServiceCollector{
		Glob: func(pat string) ([]string, error) {
			if strings.Contains(pat, "conf.d") {
				return []string{"/etc/nginx/conf.d/upstreams.conf"}, nil
			}
			if strings.Contains(pat, "sites-enabled") {
				return []string{"/etc/nginx/sites-enabled/default"}, nil
			}
			return nil, nil
		},
		ReadFile: func(path string) ([]byte, error) {
			if b, ok := files[path]; ok {
				return b, nil
			}
			return nil, os.ErrNotExist
		},
		ReadProc: func(pid int) ProcessInfo { return ProcessInfo{PID: pid} },
	}
	sched := NewScheduler(SchedulerOptions{
		NodeID:     "gomami-jpn",
		Now:        func() time.Time { return now },
		Runner:     runner,
		Collectors: []Collector{SockMemCollector{}, svcCol},
	})
	results := sched.Tick(context.Background(), false)
	for _, r := range results {
		if r.Err != nil {
			t.Fatalf("collector %s error: %v", r.Collector, r.Err)
		}
		assertValidGraphBatch(t, r.Batch)
	}
	var linked bool
	for _, ed := range results[1].Batch.Edges {
		if ed.Rel == "proxies_to" && ed.From == "service:gomami-jpn/nginx" && ed.To == "service:gomami-jpn/xray" && ed.Attrs["target_port"] == "18082" {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("expected cross-file nginx upstream to link nginx -> xray:18082, got %+v", results[1].Batch.Edges)
	}
	if raw, _ := json.Marshal(results[1].Batch); strings.Contains(string(raw), "top-secret-path") {
		t.Fatalf("location path leaked: %s", raw)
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

func TestDockerCollectorFiltersLabelsAndHandlesMissingSocket(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// Missing docker.sock returns empty batch, not error.
	absentCol := DockerCollector{
		Fetcher: func(_ context.Context) ([]byte, error) { return nil, os.ErrNotExist },
	}
	emptyBatch, err := absentCol.Collect(context.Background(), "node-nodocker", now, nil)
	if err != nil || len(emptyBatch.Entities) != 0 {
		t.Fatalf("expected clean empty batch when docker absent, got %+v err=%v", emptyBatch, err)
	}

	// Present containers: only org.latticenet.service.* labels survive; arbitrary labels are dropped.
	fixture := `[
		{
			"Id": "a1b2c3d4e5f67890",
			"Names": ["/nezha-dashboard"],
			"Image": "ghcr.io/nezhahq/nezha:v1",
			"State": "running",
			"Status": "Up 10 days",
			"Labels": {
				"org.latticenet.service.group": "cd-core",
				"com.example.secret_api_key": "DO_NOT_LEAK"
			},
			"Ports": [{"IP": "127.0.0.1", "PrivatePort": 8008, "PublicPort": 8008, "Type": "tcp"}]
		}
	]`
	col := DockerCollector{
		Fetcher: func(_ context.Context) ([]byte, error) { return []byte(fixture), nil },
	}
	batch, err := col.Collect(context.Background(), "node-pulse", now, nil)
	if err != nil {
		t.Fatalf("DockerCollector.Collect: %v", err)
	}
	if len(batch.Entities) != 1 || batch.Entities[0].ID != "container:node-pulse/nezha-dashboard" {
		t.Fatalf("unexpected docker entities: %+v", batch.Entities)
	}
	if batch.Entities[0].Labels["lattice.group"] != "cd-core" {
		t.Fatalf("expected org.latticenet.service.group forwarded, got %+v", batch.Entities[0].Labels)
	}
	raw, _ := json.Marshal(batch)
	if strings.Contains(string(raw), "DO_NOT_LEAK") {
		t.Fatalf("arbitrary docker label leaked: %s", raw)
	}
}
