package collect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// issued is a certificate made for a test, with its key.
type issued struct {
	pem, key []byte
	tls      tls.Certificate
	sha      string
}

var (
	serial  int64
	testCA  *x509.Certificate
	testKey *ecdsa.PrivateKey
)

func issue(t *testing.T, notBefore time.Time, names ...string) *issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if testCA == nil {
		testCA = &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}}
		if testKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial + 1), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: notBefore, NotAfter: notBefore.Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, testCA, &key.PublicKey, testKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return &issued{
		pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key: append([]byte(secretMarker+"\n"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...),
		tls: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		sha: hex.EncodeToString(sum[:]),
	}
}

// certHost is a host with certificate stores, configuration files and real
// listeners on loopback.
type certHost struct {
	*host
	root  string
	certs *CertCollector
	pid   int

	timers    string // what systemd says about certbot's three timers
	timersErr error

	mu     sync.Mutex
	opened []string
	asked  []string // "address name" of every handshake
}

func (h *certHost) command(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && slices.Contains(args, "certbot.timer") {
		return []byte(h.timers), h.timersErr
	}
	return h.run(ctx, name, args...)
}

func newCertHost(t *testing.T) *certHost {
	h := &certHost{host: newHost(t), root: t.TempDir(), pid: 100}
	h.certs = &CertCollector{Roster: h.roster, Root: h.root, Wait: true,
		interfaceAddrs: func() ([]net.Addr, error) { return nil, nil }}
	h.certs.opened = func(path string) {
		h.mu.Lock()
		h.opened = append(h.opened, path)
		h.mu.Unlock()
	}
	h.certs.handshake = func(ctx context.Context, address, name string) (*x509.Certificate, error) {
		h.mu.Lock()
		h.asked = append(h.asked, address+" "+name)
		h.mu.Unlock()
		return tlsHandshake(ctx, address, name)
	}
	h.timers = "ActiveState=active\n\nActiveState=inactive\n\nActiveState=inactive\n"
	return h
}

func (h *certHost) file(path, content string) {
	h.t.Helper()
	full := filepath.Join(h.root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// certbot lays a lineage out the way certbot does, links included.
func (h *certHost) certbot(name string, c *issued, authenticator string) {
	h.t.Helper()
	archive := "/etc/letsencrypt/archive/" + name
	h.file(archive+"/cert1.pem", string(c.pem))
	h.file(archive+"/fullchain1.pem", string(c.pem))
	h.file(archive+"/privkey1.pem", string(c.key))
	live := filepath.Join(h.root, "/etc/letsencrypt/live", name)
	_ = os.RemoveAll(live)
	if err := os.MkdirAll(live, 0o755); err != nil {
		h.t.Fatal(err)
	}
	for _, f := range []string{"cert", "fullchain", "privkey"} {
		if err := os.Symlink("../../archive/"+name+"/"+f+"1.pem", filepath.Join(live, f+".pem")); err != nil {
			h.t.Fatal(err)
		}
	}
	h.file("/etc/letsencrypt/live/README", "This directory contains your keys and certificates.\n")
	h.file("/etc/letsencrypt/renewal/"+name+".conf", "# renew_before_expiry = 30 days\ncert = /etc/letsencrypt/live/"+name+"/cert.pem\n[renewalparams]\naccount = "+secretMarker+
		"\nauthenticator = "+authenticator+"\ndns_cloudflare_credentials = /root/.secrets/"+secretMarker+".ini\n")
}

// acme lays a lineage out the way acme.sh does, next to its other directories.
func (h *certHost) acme(dir string, c *issued, webroot string) {
	h.t.Helper()
	domain := strings.TrimSuffix(dir, "_ecc")
	base := "/root/.acme.sh/" + dir + "/" + domain
	h.file(base+".cer", string(c.pem))
	h.file(base+".key", string(c.key))
	h.file(base+".conf", "Le_Domain='"+domain+"'\nLe_Webroot='"+webroot+"'\nLe_ReloadCmd='systemctl restart dnsproxy --token "+secretMarker+"'\nLe_RealKeyPath='/etc/tls/"+domain+".key'\n")
	h.file("/root/.acme.sh/account.conf", "SAVED_CF_Token='"+secretMarker+"'\n")
	h.file("/root/.acme.sh/ca/acme-v02.api.letsencrypt.org/directory/account.key", secretMarker)
	h.file("/root/.acme.sh/deploy/nginx.sh", "#!/bin/sh\n")
}

func (h *certHost) caddy(issuer, name string, c *issued) {
	h.t.Helper()
	base := caddyStoreDir + "/" + issuer + "/" + name + "/" + name
	h.file(base+".crt", string(c.pem))
	h.file(base+".key", string(c.key))
	h.file(base+".json", `{"sans":["`+name+`"],"issuer_data":{"token":"`+secretMarker+`"}}`)
}

// unit starts a process of a system unit and returns its pid.
func (h *certHost) unit(name, exe string) int {
	h.pid++
	h.start(fakeProcess{pid: h.pid, exe: exe, cgroup: "/system.slice/" + name})
	return h.pid
}

func (h *certHost) listens(pid int, proto, address string) {
	state := "LISTEN"
	if proto == "udp" {
		state = "UNCONN"
	}
	h.ss += fmt.Sprintf("%s %s 0 4096 %s 0.0.0.0:* users:((\"p%d\",pid=%d,fd=3))\n", proto, state, address, pid, pid)
}

// endpoint is a real listener on loopback and what clients did to it.
type endpoint struct {
	port string

	mu          sync.Mutex
	connections int
	open, peak  int
}

func (e *endpoint) count() (connections, peak int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.connections, e.peak
}

// serve accepts connections on a loopback port until the test ends, and
// reports the port as listened on by pid.
func (h *certHost) serve(pid int, handle func(net.Conn)) *endpoint {
	h.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	e := &endpoint{port: port}
	var conns sync.WaitGroup
	done := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			e.mu.Lock()
			e.connections++
			e.open++
			e.peak = max(e.peak, e.open)
			e.mu.Unlock()
			conns.Add(1)
			go func() {
				defer conns.Done()
				go func() {
					<-done
					_ = conn.Close()
				}()
				handle(conn)
				_ = conn.Close()
				e.mu.Lock()
				e.open--
				e.mu.Unlock()
			}()
		}
	}()
	h.t.Cleanup(func() {
		_ = ln.Close()
		close(done)
		conns.Wait()
	})
	if pid > 0 {
		h.listens(pid, "tcp", "*:"+port)
	}
	return e
}

// serveTLS presents the certificate that covers the name asked for, and the
// first one for any other name, as a server with a default host does.
func (h *certHost) serveTLS(pid int, certs ...*issued) *endpoint {
	config := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		for _, c := range certs {
			leaf, _ := x509.ParseCertificate(c.tls.Certificate[0])
			if leaf.VerifyHostname(hello.ServerName) == nil {
				return &c.tls, nil
			}
		}
		return &certs[0].tls, nil
	}}
	return h.serve(pid, func(conn net.Conn) {
		server := tls.Server(conn, config)
		if server.Handshake() == nil {
			_, _ = io.Copy(io.Discard, server) // until the client's close_notify
		}
	})
}

// serveSilent accepts and never says a word, as a proxy does that hides from
// probes.
func (h *certHost) serveSilent(pid int) *endpoint {
	return h.serve(pid, func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) })
}

// servePlain answers the way an HTTP server answers a TLS hello.
func (h *certHost) servePlain(pid int) *endpoint {
	return h.serve(pid, func(conn net.Conn) {
		_, _ = conn.Read(make([]byte, 512))
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	})
}

type certRow struct {
	model.GraphEntity
	cert      *certLeaf
	renewal   certRenewal
	consumers certConsumers
	links     []string // "service how port current"
}

func (h *certHost) collect(at time.Time) (model.FactBatch, error) {
	return h.certs.Collect(context.Background(), "node-1", at, NewCommandCache(h.command))
}

// scan returns the lineages by "manager/name", after checking the batch
// against the server's limits and for everything that must not leave the node.
func (h *certHost) scan(at time.Time) map[string]certRow {
	h.t.Helper()
	batch, err := h.collect(at)
	if err != nil {
		h.t.Fatal(err)
	}
	return certRows(h.t, batch)
}

func certRows(t *testing.T, batch model.FactBatch) map[string]certRow {
	t.Helper()
	assertValidGraphBatch(t, batch)
	raw, _ := json.Marshal(batch)
	for _, banned := range []string{secretMarker, "/etc/", "/root", "/var/", "/usr/", ".pem", ".conf", "127.0.0.1", "token"} {
		if strings.Contains(string(raw), banned) {
			t.Fatalf("%q is in the batch: %s", banned, raw)
		}
	}
	if len(raw) > 2<<20 {
		t.Fatalf("the batch is %d bytes", len(raw))
	}
	out := map[string]certRow{}
	ids := map[string]string{}
	for _, e := range batch.Entities {
		key := e.Labels["manager"] + "/" + e.Name
		if _, dup := out[key]; dup || e.Kind != "cert" || !strings.HasPrefix(e.ID, "cert:node-1/lineage/"+e.Labels["manager"]+"/") {
			t.Fatalf("entity %+v", e)
		}
		out[key], ids[e.ID] = certRow{GraphEntity: e}, key
	}
	for _, f := range batch.Facts {
		r := out[ids[f.Entity]]
		var err error
		switch f.Key {
		case "tls.cert":
			err = json.Unmarshal(f.Value, &r.cert)
		case "tls.renewal":
			err = json.Unmarshal(f.Value, &r.renewal)
		case "tls.consumers":
			err = json.Unmarshal(f.Value, &r.consumers)
		default:
			t.Fatalf("fact key %s is not one the server knows", f.Key)
		}
		if err != nil || f.TTLSec != 3600 {
			t.Fatal(f, err)
		}
		out[ids[f.Entity]] = r
	}
	seqs := map[int]bool{}
	for _, e := range batch.Edges {
		r, ok := out[ids[e.To]]
		if !ok || e.Rel != "secured_by" || !strings.HasPrefix(e.From, "service:node-1/") || seqs[e.Seq] {
			t.Fatalf("edge %+v", e)
		}
		seqs[e.Seq] = true
		r.links = append(r.links, strings.TrimSpace(strings.Join([]string{strings.TrimPrefix(e.From, "service:node-1/"), e.Attrs["how"], e.Attrs["port"], e.Attrs["current"]}, " ")))
		out[ids[e.To]] = r
	}
	return out
}

func (h *certHost) hash(at time.Time) string {
	h.t.Helper()
	batch, err := h.collect(at)
	if err != nil {
		h.t.Fatal(err)
	}
	hash, err := CanonicalHash(batch)
	if err != nil {
		h.t.Fatal(err)
	}
	return hash
}

func (h *certHost) asks() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.asked)
}

var issuedAt = scanTime.Add(-20 * 24 * time.Hour)

// The fleet in one host: certbot with its timer, acme.sh with its cron line
// and a certificate copied to where dnsproxy reads it, caddy with its own
// store, and listeners that are not TLS at all.
func TestLineagesAreFoundWithTheirRenewalAndTheirConsumers(t *testing.T) {
	h := newCertHost(t)
	site := issue(t, issuedAt, "site.example.net", "www.example.net")
	moved := issue(t, issuedAt, "moved.example.net")
	dns := issue(t, issuedAt, "dns.example.org")
	blog := issue(t, issuedAt, "blog.example.com")
	h.certbot("site.example.net", site, "nginx")
	h.certbot("moved.example.net", moved, secretMarker) // its host name went to another machine
	h.acme("dns.example.org_ecc", dns, "dns_cf")
	h.caddy("acme-v02.api.letsencrypt.org-directory", "blog.example.com", blog)
	h.file("/var/spool/cron/crontabs/root", "# m h dom mon dow command\n31 0 * * * \"/root/.acme.sh\"/acme.sh --cron --home \"/root/.acme.sh\" --token "+secretMarker+" > /dev/null\n")

	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), site)
	dnsproxy := h.unit("dnsproxy.service", "/usr/local/bin/dnsproxy")
	dot, doh := h.serveTLS(dnsproxy, dns), h.serveTLS(dnsproxy, dns)
	h.listens(dnsproxy, "udp", "*:53")
	h.listens(h.unit("xray.service", "/usr/local/bin/xray"), "udp", "127.0.0.1:53") // DNS, and its configuration is elsewhere
	caddyPID := h.unit("caddy.service", "/usr/bin/caddy")
	caddy := h.serveTLS(caddyPID, blog)
	web := h.servePlain(h.unit("app.service", "/opt/app"))
	h.file("/etc/nginx/nginx.conf", "http {\n include /etc/nginx/sites-enabled/*;\n}\n")
	h.file("/etc/nginx/sites-enabled/site", "server {\n listen 443 ssl;\n server_name site.example.net;\n ssl_certificate /etc/letsencrypt/live/site.example.net/fullchain.pem;\n"+
		" ssl_certificate_key /etc/letsencrypt/live/site.example.net/privkey.pem;\n location /"+secretMarker+" { return 204; }\n}\n")

	got := h.scan(scanTime)
	if len(got) != 4 {
		t.Fatalf("got %v", got)
	}
	yes, no := true, false
	for key, want := range map[string]certRow{
		"certbot/site.example.net":  {renewal: certRenewal{Manager: "certbot", Authenticator: "nginx", Scheduled: &yes}, links: []string{"systemd/nginx.service handshake " + nginx.port + " true"}},
		"certbot/moved.example.net": {renewal: certRenewal{Manager: "certbot", Scheduled: &yes}},
		"acme.sh/dns.example.org_ecc": {renewal: certRenewal{Manager: "acme.sh", Authenticator: "dns_cf", Scheduled: &yes},
			links: []string{"systemd/dnsproxy.service handshake " + dot.port + " true", "systemd/dnsproxy.service handshake " + doh.port + " true"}},
		"caddy/blog.example.com": {renewal: certRenewal{Manager: "caddy", Scheduled: &yes}, links: []string{"systemd/caddy.service handshake " + caddy.port + " true"}},
	} {
		r := got[key]
		slices.Sort(want.links)
		slices.Sort(r.links)
		if fmt.Sprint(r.links) != fmt.Sprint(want.links) || r.renewal.Authenticator != want.renewal.Authenticator || r.renewal.Manager != want.renewal.Manager ||
			r.renewal.Scheduled == nil || !*r.renewal.Scheduled || r.consumers != (certConsumers{Checked: true}) || r.Labels["issuer"] != "Test CA" {
			t.Errorf("%s: %+v, scheduled %v", key, r, r.renewal.Scheduled)
		}
	}
	if c := got["certbot/site.example.net"].cert; c.SHA256 != site.sha || fmt.Sprint(c.DNSNames) != "[site.example.net www.example.net]" || c.SubjectCN != "site.example.net" ||
		c.IssuerCN != "Test CA" || !c.NotAfter.Equal(issuedAt.Add(90*24*time.Hour)) || !c.NotBefore.Equal(issuedAt) {
		t.Errorf("tls.cert: %+v", c)
	}
	if n, _ := web.count(); n != 1 {
		t.Errorf("a listener that showed it does not speak TLS was asked %d times", n)
	}

	// Nothing schedules a renewal any more.
	h.timers = "ActiveState=inactive\n\nActiveState=inactive\n\nActiveState=inactive\n"
	h.file("/var/spool/cron/crontabs/root", "# 31 0 * * * /root/.acme.sh/acme.sh --cron\n")
	if err := os.RemoveAll(filepath.Join(h.proc, strconv.Itoa(caddyPID))); err != nil {
		t.Fatal(err)
	}
	got = h.scan(scanTime.Add(10 * time.Minute))
	for _, key := range []string{"certbot/site.example.net", "acme.sh/dns.example.org_ecc", "caddy/blog.example.com"} {
		if s := got[key].renewal.Scheduled; s == nil || *s != no {
			t.Errorf("%s: scheduled %v, want false", key, s)
		}
	}
	// And when the node cannot tell, it does not say.
	h.timersErr = errors.New("Failed to connect to bus")
	if err := os.Chmod(filepath.Join(h.root, "/var/spool/cron/crontabs/root"), 0); err != nil {
		t.Fatal(err)
	}
	got = h.scan(scanTime.Add(20 * time.Minute))
	for _, key := range []string{"certbot/site.example.net", "acme.sh/dns.example.org_ecc"} {
		if s := got[key].renewal.Scheduled; s != nil && os.Getuid() != 0 {
			t.Errorf("%s: scheduled %v, want it absent", key, *s)
		}
	}

	for _, path := range h.opened {
		base := filepath.Base(path)
		if strings.Contains(base, "key") || base == "account.conf" || strings.HasSuffix(base, ".json") {
			t.Errorf("%s was opened", path)
		}
	}
}

func TestAnOlderVersionStillServedIsNotCurrent(t *testing.T) {
	h := newCertHost(t)
	old := issue(t, issuedAt, "site.example.net")
	h.certbot("site.example.net", old, "nginx")
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), old)
	link := "systemd/nginx.service handshake " + nginx.port + " "
	if got := h.scan(scanTime)["certbot/site.example.net"]; fmt.Sprint(got.links) != "["+link+"true]" {
		t.Fatalf("before the renewal: %+v", got)
	}

	// certbot renews and nobody reloads nginx.
	renewed := issue(t, scanTime, "site.example.net")
	h.certbot("site.example.net", renewed, "nginx")
	got := h.scan(scanTime.Add(10 * time.Minute))["certbot/site.example.net"]
	if fmt.Sprint(got.links) != "["+link+"false]" || got.cert.SHA256 != renewed.sha || !got.consumers.Checked {
		t.Errorf("after the renewal: %+v", got)
	}
	if n, _ := nginx.count(); n != 2 {
		t.Errorf("a changed lineage must be asked for again, got %d connections", n)
	}
}

func TestACertificateNobodyServes(t *testing.T) {
	setup := func() (*certHost, int) {
		h := newCertHost(t)
		h.certbot("site.example.net", issue(t, issuedAt, "site.example.net"), "nginx")
		h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
		// Another certificate for the name, newer than the file: not from this lineage.
		h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), issue(t, issuedAt.Add(time.Hour), "site.example.net"))
		h.servePlain(h.unit("app.service", "/opt/app"))
		return h, h.unit("sing-box.service", "/usr/bin/sing-box")
	}
	unused := func(h *certHost) certRow {
		t.Helper()
		all := h.scan(scanTime)
		got := all["certbot/moved.example.net"]
		if len(got.links)+len(all["certbot/site.example.net"].links) != 0 {
			t.Fatalf("links %v and %v", got.links, all["certbot/site.example.net"].links)
		}
		return got
	}

	h, _ := setup()
	if got := unused(h); got.consumers != (certConsumers{Checked: true}) {
		t.Errorf("everything answered: %+v", got.consumers)
	}

	h, proxy := setup()
	silent := h.serveSilent(proxy)
	h.certs.handshakeTimeout = 150 * time.Millisecond
	if got := unused(h); got.consumers != (certConsumers{Reason: "no_answer"}) {
		t.Errorf("one listener stayed silent: %+v", got.consumers)
	}
	if n, _ := silent.count(); n != 1 {
		t.Errorf("a silent listener was asked %d times", n)
	}

	// Its configuration is on disk and names another certificate, also one
	// that was copied out of a manager's directory.
	h, proxy = setup()
	h.serveSilent(proxy)
	h.certs.handshakeTimeout = 150 * time.Millisecond
	other := issue(t, issuedAt, "proxy.example.net")
	h.file("/etc/tls/proxy.crt", string(other.pem))
	h.file("/etc/tls/proxy.key", string(other.key))
	h.file("/etc/sing-box/config.json", `{"inbounds":[{"type":"shadowsocks","password":"`+secretMarker+`"},{"type":"trojan","tls":{"certificate_path":"/etc/tls/proxy.crt","key_path":"/etc/tls/proxy.key"}}]}`)
	if got := unused(h); got.consumers != (certConsumers{Checked: true}) {
		t.Errorf("silent, and its configuration names another certificate: %+v", got.consumers)
	}
	for _, path := range h.opened {
		if strings.HasSuffix(path, ".key") {
			t.Errorf("%s was opened", path)
		}
	}

	for name, config := range map[string]string{
		"a certificate inside the configuration": `{"tls":{"certificate":["` + inlineCertMarker + `"]}}`,
		"a certificate file that is gone":        `{"tls":{"certificate_path":"/etc/tls/gone.crt"}}`,
		"a key where the certificate should be":  `{"tls":{"certificate_path":"/etc/tls/proxy.key"}}`,
		"a path with a variable":                 `{"tls":{"certificate_path":"$HOME/proxy.crt"}}`,
	} {
		h, proxy = setup()
		h.serveSilent(proxy)
		h.certs.handshakeTimeout = 150 * time.Millisecond
		h.file("/etc/tls/proxy.key", string(other.key))
		h.file("/etc/sing-box/config.json", config)
		if got := unused(h); got.consumers != (certConsumers{Reason: "no_answer"}) {
			t.Errorf("silent, with %s: %+v", name, got.consumers)
		}
		for _, path := range h.opened {
			if strings.HasSuffix(path, ".key") {
				t.Errorf("%s was opened", path)
			}
		}
	}
}

func TestACopiedCertificateIsFoundByItsFingerprintAndItsNames(t *testing.T) {
	h := newCertHost(t)
	old := issue(t, issuedAt.Add(-60*24*time.Hour), "*.example.net", "example.net")
	wild := issue(t, issuedAt, "*.example.net", "example.net")
	h.acme("*.example.net_ecc", wild, "dns_cf")
	h.certbot("other.example.org", issue(t, issuedAt, "other.example.org"), "standalone")

	// hysteria listens on QUIC only, and reads a copy.
	hysteria := h.unit("hysteria-server.service", "/usr/local/bin/hysteria")
	h.listens(hysteria, "udp", "*:443")
	h.file("/etc/hysteria/config.yaml", "listen: :443\ntls:\n  cert: /etc/hysteria/server.crt\n  key: /etc/hysteria/server.key\nauth:\n  password: "+secretMarker+"\n")
	h.file("/etc/hysteria/server.crt", string(wild.pem))
	h.file("/etc/hysteria/server.key", string(wild.key))
	// xray was given a copy before the last renewal.
	xray := h.unit("xray.service", "/usr/local/bin/xray")
	h.listens(xray, "udp", "*:8443")
	h.file("/usr/local/etc/xray/config.json", `{"inbounds":[{"streamSettings":{"tlsSettings":{"certificates":[{"certificateFile": "/usr/local/etc/xray/cert.pem","keyFile":"/usr/local/etc/xray/cert.key"}]}}}]}`)
	h.file("/usr/local/etc/xray/cert.pem", string(old.pem))
	h.file("/usr/local/etc/xray/cert.key", string(old.key))
	// nginx serves the wildcard for a name the node cannot guess.
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), issue(t, issuedAt, "default.invalid"), wild)

	got := h.scan(scanTime)
	row := got["acme.sh/*.example.net_ecc"]
	slices.Sort(row.links)
	want := []string{"systemd/hysteria-server.service config", "systemd/nginx.service handshake " + nginx.port + " true", "systemd/xray.service config  false"}
	if fmt.Sprint(row.links) != fmt.Sprint(want) || row.consumers != (certConsumers{Checked: true}) {
		t.Errorf("got %q and %+v, want %q", row.links, row.consumers, want)
	}
	if !strings.HasPrefix(row.ID, "cert:node-1/lineage/acme.sh/_.example.net_ecc-") || fmt.Sprint(row.cert.DNSNames) != "[*.example.net example.net]" {
		t.Errorf("a wildcard keeps its name and gets an id the server accepts: %s %v", row.ID, row.cert.DNSNames)
	}
	if !slices.ContainsFunc(h.asks(), func(a string) bool { return strings.HasSuffix(a, " lattice-probe.example.net") }) {
		t.Errorf("a name under the wildcard must be asked for: %v", h.asks())
	}
	if other := got["certbot/other.example.org"]; len(other.links) != 0 || !other.consumers.Checked {
		t.Errorf("the other lineage: %+v", other)
	}

	// The same listeners, and a configuration that is somewhere else.
	if err := os.Remove(filepath.Join(h.root, "/etc/hysteria/config.yaml")); err != nil {
		t.Fatal(err)
	}
	if c := h.scan(scanTime.Add(10 * time.Minute))["certbot/other.example.org"].consumers; c != (certConsumers{Reason: "config_unknown"}) {
		t.Errorf("a QUIC listener nobody can ask and no configuration to read: %+v", c)
	}
}

func TestTwoManagersHoldingOneName(t *testing.T) {
	h := newCertHost(t)
	byCertbot, byAcme := issue(t, issuedAt.Add(24*time.Hour), "app.example.net"), issue(t, issuedAt, "app.example.net")
	h.certbot("app.example.net", byCertbot, "webroot")
	h.acme("app.example.net_ecc", byAcme, "/var/www/html")
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), byAcme)
	got := h.scan(scanTime)
	if r := got["acme.sh/app.example.net_ecc"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+nginx.port+" true]" || r.renewal.Authenticator != "webroot" {
		t.Errorf("the one that is served: %+v", r)
	}
	if r := got["certbot/app.example.net"]; len(r.links) != 0 || !r.consumers.Checked {
		t.Errorf("the one that is not must not read as an older version of the other: %+v", r)
	}
}

func TestABrokenCertificateFileIsReportedAsOne(t *testing.T) {
	h := newCertHost(t)
	h.certbot("good.example.net", issue(t, issuedAt, "good.example.net"), "nginx")
	h.certbot("broken.example.net", issue(t, issuedAt, "broken.example.net"), "nginx")
	h.file("/etc/letsencrypt/archive/broken.example.net/cert1.pem", "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
	h.acme("empty.example.net_ecc", issue(t, issuedAt, "empty.example.net"), "no")
	h.file("/root/.acme.sh/empty.example.net_ecc/empty.example.net.cer", "")
	got := h.scan(scanTime)
	for _, key := range []string{"certbot/broken.example.net", "acme.sh/empty.example.net_ecc"} {
		if r, ok := got[key]; !ok || r.cert != nil || r.consumers != (certConsumers{Reason: "certificate_unreadable"}) || r.renewal.Manager == "" {
			t.Errorf("%s: %+v", key, r)
		}
	}
	if r := got["certbot/good.example.net"]; r.cert == nil || !r.consumers.Checked {
		t.Errorf("the lineage next to it: %+v", r)
	}
	if a := got["acme.sh/empty.example.net_ecc"].renewal.Authenticator; a != "standalone" {
		t.Errorf("authenticator %q", a)
	}
}

func TestANodeWithoutCertificatesReportsNoneAndAsksNobody(t *testing.T) {
	h := newCertHost(t)
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), issue(t, issuedAt, "site.example.net"))
	batch, err := h.collect(scanTime)
	if n, _ := nginx.count(); err != nil || len(batch.Entities)+len(batch.Edges)+len(batch.Facts) != 0 || n != 0 {
		t.Errorf("batch %+v, err %v, %d connections", batch, err, n)
	}
}

func TestAStoreThatCannotBeReadIsAFailure(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	h := newCertHost(t)
	h.certbot("site.example.net", issue(t, issuedAt, "site.example.net"), "nginx")
	live := filepath.Join(h.root, certbotLiveDir)
	if err := os.Chmod(live, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(live, 0o755) })
	if batch, err := h.collect(scanTime); err == nil {
		t.Errorf("an agent without root must not report a host without certificates: %+v", batch)
	}
}

func TestOnlyListenersOfThisHostAreAskedAndGently(t *testing.T) {
	h := newCertHost(t)
	site := issue(t, issuedAt, "site.example.net", "www.example.net")
	h.certbot("site.example.net", site, "nginx")
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
	nginxPID := h.unit("nginx.service", "/usr/sbin/nginx")
	nginx := h.serveTLS(nginxPID, site)
	h.ss += fmt.Sprintf("tcp LISTEN 0 511 [::]:%s [::]:* users:((\"nginx\",pid=%d,fd=4))\n", nginx.port, nginxPID)
	h.ss += fmt.Sprintf("tcp LISTEN 0 511 0.0.0.0:%s 0.0.0.0:* users:((\"nginx\",pid=%d,fd=5))\n", nginx.port, nginxPID)
	h.listens(h.unit("nginx-blue.service", "/usr/sbin/nginx"), "tcp", "*:"+nginx.port) // a second unit shares the port

	// A pool of a thousand local exits, sshd, and a socket systemd holds for a
	// service that is not running.
	pool := h.unit("pool.service", "/usr/bin/sing-box")
	for port := 25000; port < 26000; port++ {
		h.listens(pool, "tcp", "127.0.0.1:"+strconv.Itoa(port))
	}
	h.listens(h.unit("ssh.service", "/usr/sbin/sshd"), "tcp", "0.0.0.0:22")
	h.start(fakeProcess{pid: 1, exe: "/usr/lib/systemd/systemd", cgroup: "/init.scope"})
	h.listens(1, "tcp", "*:9090")

	got := h.scan(scanTime)
	if r := got["certbot/moved.example.net"]; !r.consumers.Checked || len(r.links) != 0 {
		t.Errorf("%+v", r)
	}
	if r := got["certbot/site.example.net"]; len(r.links) != 2 {
		t.Errorf("both units behind the port serve it: %v", r.links)
	}
	for _, a := range h.asks() {
		if !strings.HasPrefix(a, "127.0.0.1:"+nginx.port+" ") {
			t.Errorf("asked %s", a)
		}
	}
	if n, peak := nginx.count(); n != 3 || peak != 1 {
		t.Errorf("one listener behind four sockets, two lineages with three names to ask for: %d connections, %d at a time", n, peak)
	}

	// A listener bound to an address the host does not have is never dialled.
	h.listens(nginxPID, "tcp", "192.0.2.10:443")
	h.listens(nginxPID, "tcp", "[fe80::1]:443")
	got = h.scan(scanTime.Add(10 * time.Minute))
	if r := got["certbot/moved.example.net"]; r.consumers != (certConsumers{Reason: "not_local"}) {
		t.Errorf("%+v", r.consumers)
	}
	for _, a := range h.asks() {
		if !strings.HasPrefix(a, "127.0.0.1:") {
			t.Errorf("asked %s", a)
		}
	}
	// One that it has is.
	h.certs.interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	h.ss = strings.ReplaceAll(h.ss, "[fe80::1]:443", "127.0.0.1:"+nginx.port)
	var asked []string
	h.certs.handshake = func(_ context.Context, address, _ string) (*x509.Certificate, error) {
		h.mu.Lock()
		asked = append(asked, address) // the test itself must not dial it either
		h.mu.Unlock()
		return nil, dialError{errors.New("no route")}
	}
	got = h.scan(scanTime.Add(20 * time.Minute))
	if !slices.Contains(asked, "192.0.2.10:443") {
		t.Errorf("a listener bound to an address of the host was not asked: %v", asked)
	}
	// A connection that could not be made is not an answer.
	if r := got["certbot/moved.example.net"]; r.consumers != (certConsumers{Reason: "no_answer"}) {
		t.Errorf("%+v", r.consumers)
	}
}

func TestContainersAndTargets(t *testing.T) {
	h := newCertHost(t)
	site, outside := issue(t, issuedAt, "site.example.net"), issue(t, issuedAt, "notes.example.com")
	h.certbot("site.example.net", site, "nginx")
	h.start(fakeProcess{pid: 10, exe: "/usr/bin/dockerd", cgroup: "/system.slice/docker.service"})
	web := h.serveTLS(0, site)
	notes := h.serveTLS(0, outside)
	gone := h.serveSilent(0)
	h.docker = `[{"Id":"` + strings.Repeat("01", 32) + `","Names":["/web-1"],"State":"running","Status":"Up","Labels":{"com.docker.compose.project":"web","com.docker.compose.service":"proxy"},
 "Ports":[{"IP":"0.0.0.0","PrivatePort":443,"PublicPort":` + web.port + `,"Type":"tcp"},{"IP":"::","PrivatePort":443,"PublicPort":` + web.port + `,"Type":"tcp"}]}]`
	h.certs.Targets = ParseCertTargets("127.0.0.1:" + notes.port + "@notes.example.com, 127.0.0.1:" + web.port + "@site.example.net,127.0.0.1:" + gone.port)
	h.certs.handshakeTimeout = 150 * time.Millisecond

	got := h.scan(scanTime)
	if r := got["certbot/site.example.net"]; fmt.Sprint(r.links) != "[compose/web/proxy handshake "+web.port+" true]" || !r.consumers.Checked {
		t.Errorf("served by a container: %+v", r)
	}
	if r := got["target/notes.example.com"]; r.cert == nil || r.cert.SHA256 != outside.sha || r.renewal != (certRenewal{Manager: "target"}) || r.consumers != (certConsumers{Reason: "target"}) {
		t.Errorf("a target no lineage covers: %+v", r)
	}
	if len(got) != 3 {
		t.Fatalf("a target that serves a lineage of this host is that lineage: %v", got)
	}
	for key, r := range got {
		if strings.HasPrefix(key, "target/endpoint-") && (r.cert != nil || r.consumers != (certConsumers{Reason: "no_answer"})) {
			t.Errorf("a target that does not answer: %+v", r)
		}
	}

	// Docker stops answering: what the containers serve is unknown.
	h.dockerErr = errors.New("timeout")
	if c := h.scan(scanTime.Add(time.Minute))["certbot/site.example.net"].consumers; c != (certConsumers{Reason: "containers_unknown"}) {
		t.Errorf("%+v", c)
	}
}

func TestTheSameNameTwiceInCaddysStore(t *testing.T) {
	h := newCertHost(t)
	first, second := issue(t, issuedAt, "blog.example.com"), issue(t, issuedAt.Add(time.Hour), "blog.example.com")
	h.caddy("acme-v02.api.letsencrypt.org-directory", "blog.example.com", first)
	h.caddy("acme.zerossl.com-v2-dv90", "blog.example.com", second)
	h.caddy("local", "wildcard_.internal", issue(t, issuedAt, "*.internal"))
	got := h.scan(scanTime)
	if r := got["caddy/blog.example.com"]; len(got) != 2 || r.cert.SHA256 != second.sha || *r.renewal.Scheduled {
		t.Errorf("got %v", got)
	}
}

func TestLimits(t *testing.T) {
	t.Run("many lineages", func(t *testing.T) {
		h := newCertHost(t)
		var names []string
		for i := range 99 {
			names = append(names, fmt.Sprintf("a-long-label-to-fill-the-fact-%03d.subdomain.example.net", i))
		}
		many := issue(t, issuedAt, names...)
		for i := range 520 {
			c := many
			if i < 30 {
				c = issue(t, issuedAt.Add(-time.Duration(i)*time.Hour), fmt.Sprintf("soon-%d.example.net", i))
			}
			h.file(fmt.Sprintf("%s/local/h%d.example.net/h%d.example.net.crt", caddyStoreDir, i, i), string(c.pem))
		}
		h.certs.Targets = ParseCertTargets("127.0.0.1:1@a.example.net,127.0.0.1:2@b.example.net")
		got := h.scan(scanTime)
		if len(got) != 500 {
			t.Fatalf("got %d lineages", len(got))
		}
		for i := range 30 {
			if _, ok := got[fmt.Sprintf("caddy/h%d.example.net", i)]; !ok {
				t.Errorf("lineage %d expires first and was cut", i)
			}
		}
		if c := got["caddy/h100.example.net"].cert; !c.Truncated || len(c.DNSNames) >= 99 {
			t.Errorf("a certificate with a hundred names: %d names, truncated %v", len(c.DNSNames), c.Truncated)
		}
	})

	t.Run("many listeners", func(t *testing.T) {
		h := newCertHost(t)
		site := issue(t, issuedAt, "site.example.net")
		h.certbot("site.example.net", site, "nginx")
		h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
		pid := h.unit("nginx.service", "/usr/sbin/nginx")
		var all []*endpoint
		for range 70 {
			all = append(all, h.serveTLS(pid, site))
		}
		got := h.scan(scanTime)
		asked := 0
		for _, e := range all {
			if n, _ := e.count(); n > 0 {
				asked++
			}
		}
		if r := got["certbot/moved.example.net"]; asked != maxListeners || r.consumers != (certConsumers{Reason: "limit"}) {
			t.Errorf("%d listeners asked, %+v", asked, r.consumers)
		}
		if r := got["certbot/site.example.net"]; len(r.links) != maxListeners || r.consumers.Checked {
			t.Errorf("%d links, %+v", len(r.links), r.consumers)
		}
	})

	t.Run("many names", func(t *testing.T) {
		h := newCertHost(t)
		for i := range 300 {
			h.file(fmt.Sprintf("%s/local/h%d.example.net/h%d.example.net.crt", caddyStoreDir, i, i), string(issue(t, issuedAt.Add(time.Duration(i)*time.Hour), fmt.Sprintf("h%d.example.net", i)).pem))
		}
		pid := h.unit("caddy.service", "/usr/bin/caddy")
		a, b := h.serveTLS(pid, issue(t, issuedAt, "default.invalid")), h.serveTLS(pid, issue(t, issuedAt, "default.invalid"))
		got := h.scan(scanTime)
		na, _ := a.count()
		nb, _ := b.count()
		if na+nb > maxHandshakes || na != 256 {
			t.Errorf("%d and %d handshakes", na, nb)
		}
		if first, last := got["caddy/h0.example.net"].consumers, got["caddy/h299.example.net"].consumers; first != (certConsumers{Checked: true}) || last != (certConsumers{Reason: "limit"}) {
			t.Errorf("the first to expire %+v, the last %+v", first, last)
		}
	})

	t.Run("listeners that never answer", func(t *testing.T) {
		h := newCertHost(t)
		h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
		pid := h.unit("proxy.service", "/opt/proxy")
		var all []*endpoint
		for range 24 {
			all = append(all, h.serveSilent(pid))
		}
		h.certs.handshakeTimeout, h.certs.passBudget = 200*time.Millisecond, 500*time.Millisecond
		start := time.Now()
		got := h.scan(scanTime)
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("the pass took %s with a budget of 500ms", took)
		}
		total := 0
		for _, e := range all {
			n, _ := e.count()
			if total += n; n > 1 {
				t.Errorf("a silent listener was asked %d times", n)
			}
		}
		// Four at a time, 200 ms each, 500 ms in all: some were never reached.
		if c := got["certbot/moved.example.net"].consumers; total >= len(all) || c != (certConsumers{Reason: "time_budget"}) {
			t.Errorf("%d of %d listeners asked, %+v", total, len(all), c)
		}
		// No retry before the next round is due.
		h.scan(scanTime.Add(10 * time.Minute))
		h.scan(scanTime.Add(5 * time.Hour))
		again := 0
		for _, e := range all {
			n, _ := e.count()
			again += n
		}
		if again != total {
			t.Errorf("listeners were asked again: %d connections, then %d", total, again)
		}
	})
}

func TestAnUnchangedHostKeepsOneHashAndIsAskedEverySixHours(t *testing.T) {
	h := newCertHost(t)
	site := issue(t, issuedAt, "site.example.net")
	h.certbot("site.example.net", site, "nginx")
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
	h.acme("dns.example.org_ecc", issue(t, issuedAt, "dns.example.org"), "dns_cf")
	pid := h.unit("nginx.service", "/usr/sbin/nginx")
	nginx := h.serveTLS(pid, site)
	h.file("/etc/nginx/nginx.conf", "events {}\nhttp { server { listen 443 ssl; ssl_certificate /etc/letsencrypt/live/site.example.net/fullchain.pem; } }\n")

	want := h.hash(scanTime)
	first, _ := nginx.count()
	at := scanTime
	for range 35 { // five hours and fifty minutes
		at = at.Add(10 * time.Minute)
		if got := h.hash(at); got != want {
			t.Fatalf("the scan at %s has another hash", at)
		}
	}
	if n, _ := nginx.count(); n != first {
		t.Fatalf("an unchanged host was asked again within six hours: %d connections, then %d", first, n)
	}
	if got := h.hash(at.Add(10 * time.Minute)); got != want {
		t.Error("the second round changed the hash")
	}
	if n, _ := nginx.count(); n != 2*first {
		t.Errorf("after six hours: %d connections, want %d", n, 2*first)
	}

	// A new listener is a reason to ask again, but not on every scan.
	at = at.Add(25 * time.Minute)
	other := h.serveTLS(pid, site)
	if h.hash(at) == want {
		t.Error("a second listener that serves the certificate must show")
	}
	if n, _ := other.count(); n == 0 {
		t.Error("the new listener was not asked")
	}
	before, _ := nginx.count()
	h.serveTLS(pid, site)
	h.hash(at.Add(time.Minute))
	if n, _ := nginx.count(); n != before {
		t.Error("a listener that appeared a minute after a round started another one")
	}
	// A clock set back must not freeze the answers.
	h.hash(at.Add(-24 * time.Hour))
	if n, _ := nginx.count(); n == before {
		t.Error("no round after the clock was set back")
	}
}

// The agent's cycle has ten seconds for every collector together, so Collect
// must not wait for the handshakes.
func TestTheHandshakesDoNotHoldTheCycle(t *testing.T) {
	h := newCertHost(t)
	site := issue(t, issuedAt, "site.example.net")
	h.certbot("site.example.net", site, "nginx")
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), site)
	h.serveSilent(h.unit("proxy.service", "/opt/proxy"))
	h.certs.Wait = false
	h.certs.handshakeTimeout = 300 * time.Millisecond

	start := time.Now()
	got := h.scan(scanTime)
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Errorf("Collect took %s", took)
	}
	if r := got["certbot/site.example.net"]; r.consumers != (certConsumers{Reason: "pending"}) || len(r.links) != 0 || r.cert == nil {
		t.Errorf("before the first round ends: %+v", r)
	}
	if c := h.certs.Cadence(); c != passPoll {
		t.Errorf("cadence %s while a round is open", c)
	}
	// Scans during the round start no second one.
	for i := range 20 {
		h.scan(scanTime.Add(time.Duration(i) * time.Second))
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.certs.mu.Lock()
		open := h.certs.running != nil
		h.certs.mu.Unlock()
		if !open {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the round did not end")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c := h.certs.Cadence(); c != passPoll {
		t.Errorf("cadence %s with a result nobody has reported", c)
	}
	got = h.scan(scanTime.Add(time.Minute))
	if r := got["certbot/site.example.net"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+nginx.port+" true]" || r.consumers != (certConsumers{Reason: "no_answer"}) {
		t.Errorf("after the round: %+v", r)
	}
	if c := h.certs.Cadence(); c != certCadence {
		t.Errorf("cadence %s afterwards", c)
	}
	if n, _ := nginx.count(); n != 1 {
		t.Errorf("%d rounds", n)
	}
}

func TestARoundEndsWhenTheAgentStops(t *testing.T) {
	h := newCertHost(t)
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
	pid := h.unit("proxy.service", "/opt/proxy")
	for range 12 {
		h.serveSilent(pid)
	}
	lifetime, stop := context.WithCancel(context.Background())
	h.certs.Lifetime, h.certs.Wait = lifetime, false
	h.certs.handshakeTimeout, h.certs.passBudget = 30*time.Second, time.Minute
	h.scan(scanTime)
	time.Sleep(50 * time.Millisecond)
	stop()
	h.certs.Wait = true
	start := time.Now()
	got := h.scan(scanTime.Add(time.Minute))
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the round went on for %s after the agent stopped", took)
	}
	if c := got["certbot/moved.example.net"].consumers; c != (certConsumers{Reason: "time_budget"}) {
		t.Errorf("a round that was cut short must not read as checked: %+v", c)
	}
}

func TestAScanNeedsLittleMemory(t *testing.T) {
	h := newCertHost(t)
	var all []*issued
	for i := range 20 {
		c := issue(t, issuedAt, fmt.Sprintf("h%d.example.net", i))
		h.certbot(fmt.Sprintf("h%d.example.net", i), c, "nginx")
		all = append(all, c)
	}
	pid := h.unit("nginx.service", "/usr/sbin/nginx")
	for range 12 {
		h.serveTLS(pid, all...)
	}
	pool := h.unit("sing-box.service", "/usr/bin/sing-box")
	for port := 25000; port < 26000; port++ {
		h.listens(pool, "tcp", "127.0.0.1:"+strconv.Itoa(port))
	}
	// A megabyte of nginx and a pool configuration of two.
	var conf strings.Builder
	for i := range 20 {
		fmt.Fprintf(&conf, "server {\n listen 443 ssl;\n ssl_certificate /etc/letsencrypt/live/h%d.example.net/fullchain.pem;\n%s}\n", i, strings.Repeat(" # filler filler filler filler filler\n", 1400))
	}
	h.file("/etc/nginx/nginx.conf", conf.String())
	h.file("/etc/sing-box/config.json", `{"inbounds":[`+strings.Repeat(`{"type":"socks","listen":"127.0.0.1","users":[{"username":"u","password":"p"}]},`, 25000)+`{}]}`)
	h.certs.handshake = nil // the recorder of this test keeps every call

	// The first scan pays for what the agent has loaded anyway, the TLS stack.
	// The list of processes and sockets is the units collector's, which runs
	// before this one in the same cycle.
	h.scan(scanTime)
	h.certs.opened = nil
	at := scanTime.Add(7 * time.Hour)
	cache := NewCommandCache(h.command)
	if _, err := h.roster.view(context.Background(), at, cache); err != nil {
		t.Fatal(err)
	}
	var before, sample runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	done := make(chan struct{})
	peak := make(chan uint64)
	go func() {
		var high uint64
		for {
			runtime.GC() // what is alive, not what waits to be collected
			runtime.ReadMemStats(&sample)
			high = max(high, sample.HeapAlloc)
			select {
			case <-done:
				peak <- high
				return
			default:
			}
		}
	}()
	batch, err := h.certs.Collect(context.Background(), "node-1", at, cache)
	close(done)
	grew := int64(<-peak) - int64(before.HeapAlloc)
	if err != nil {
		t.Fatal(err)
	}
	got := certRows(t, batch)
	if len(got) != 20 || len(got["certbot/h7.example.net"].links) != 12 {
		t.Fatalf("%d lineages, %d links, %+v", len(got), len(got["certbot/h7.example.net"].links), got["certbot/h7.example.net"].consumers)
	}
	t.Logf("peak live heap grew by %d KiB, test servers included", grew>>10)
	if grew > 2<<20 {
		t.Errorf("a scan with 20 lineages, 12 TLS listeners and 3 MB of configuration held %d KiB", grew>>10)
	}
}

func TestNginxConfigurationIsReadThroughItsIncludes(t *testing.T) {
	h := newCertHost(t)
	site, old := issue(t, scanTime, "site.example.net"), issue(t, issuedAt, "site.example.net")
	h.certbot("site.example.net", site, "nginx")
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
	// nginx is up and answers nobody on this port within the time allowed.
	h.serveSilent(h.unit("nginx.service", "/usr/sbin/nginx"))
	h.certs.handshakeTimeout = 100 * time.Millisecond
	h.file("/etc/nginx/nginx.conf", "# ssl_certificate /etc/nginx/commented-out.pem;\nhttp {\n include mime.types;\n include vhosts/*.conf;\n include /etc/nginx/nginx.conf;\n}\n")
	h.file("/etc/nginx/mime.types", "types { text/html html; }\n")
	h.file("/etc/nginx/vhosts/site.conf", "server { listen 443 ssl; ssl_certificate ssl/site.pem; ssl_certificate_key ssl/site.key; }\n")
	h.file("/etc/nginx/ssl/site.pem", string(old.pem)) // copied before the renewal
	h.file("/etc/nginx/ssl/site.key", string(old.key))

	got := h.scan(scanTime)
	if r := got["certbot/site.example.net"]; fmt.Sprint(r.links) != "[systemd/nginx.service config  false]" || !r.consumers.Checked {
		t.Errorf("an old copy named in an included file: %+v", r)
	}
	if r := got["certbot/moved.example.net"]; len(r.links) != 0 || !r.consumers.Checked {
		t.Errorf("%+v", r)
	}
	for _, path := range h.opened {
		if strings.Contains(path, "key") || strings.Contains(path, "commented-out") {
			t.Errorf("%s was opened", path)
		}
	}

	// A long file is read through a window; a directive may sit on its edge.
	for _, pad := range []int{configWindow - 60, configWindow - 30, configWindow - 1, 3 * configWindow} {
		h.file("/etc/nginx/vhosts/site.conf", strings.Repeat("#", pad)+"\nserver { listen 443 ssl; ssl_certificate ssl/site.pem; }\n"+strings.Repeat(" ", configWindow))
		if r := h.scan(scanTime)["certbot/site.example.net"]; len(r.links) != 1 {
			t.Errorf("with %d bytes before the directive: %+v", pad, r.links)
		}
	}
	h.file("/etc/nginx/vhosts/site.conf", "server { listen 443 ssl; ssl_certificate $ssl_server_name.pem; }\n")
	if r := h.scan(scanTime)["certbot/moved.example.net"]; r.consumers != (certConsumers{Reason: "no_answer"}) {
		t.Errorf("a certificate chosen by a variable cannot be read: %+v", r.consumers)
	}
}
