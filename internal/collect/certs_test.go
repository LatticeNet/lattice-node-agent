package collect

import (
	"bytes"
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
	return issueFrom(t, notBefore, names[0], names...)
}

// issueFrom is issue with a subject of the caller's choice.
func issueFrom(t *testing.T, notBefore time.Time, subject string, names ...string) *issued {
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
		SerialNumber: big.NewInt(serial + 1), Subject: pkix.Name{CommonName: subject},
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

// certHost is a host with certificate stores, configuration files, units and
// real listeners on loopback. It starts with the agent's own unit, so that
// systemd has something to list.
type certHost struct {
	*host
	root    string
	certs   *CertCollector
	pid     int
	explain bytes.Buffer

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
	h.certs = &CertCollector{Roster: h.roster, Units: h.units, Root: h.root, Wait: true, Explain: &h.explain,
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
	h.unit("lattice-agent.service", "/usr/local/bin/lattice-agent")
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

func (h *certHost) link(target, path string) {
	h.t.Helper()
	full := filepath.Join(h.root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Symlink(target, full); err != nil {
		h.t.Fatal(err)
	}
}

// keysOpened lists the files that were opened and hold a private key.
func (h *certHost) keysOpened() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, path := range h.opened {
		if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "PRIVATE KEY") {
			out = append(out, filepath.Base(path))
		}
	}
	return out
}

// certbot lays a lineage out the way certbot does, links included.
func (h *certHost) certbot(name string, c *issued, authenticator string) {
	h.t.Helper()
	archive := "/etc/letsencrypt/archive/" + name
	h.file(archive+"/cert1.pem", string(c.pem))
	h.file(archive+"/fullchain1.pem", string(c.pem))
	h.file(archive+"/privkey1.pem", string(c.key))
	_ = os.RemoveAll(filepath.Join(h.root, "/etc/letsencrypt/live", name))
	for _, f := range []string{"cert", "fullchain", "privkey"} {
		h.link("../../archive/"+name+"/"+f+"1.pem", "/etc/letsencrypt/live/"+name+"/"+f+".pem")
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

// unit starts a process of a system unit somebody installed by hand, tells
// systemd about it, and returns the pid.
func (h *certHost) unit(name, exe string) int {
	return h.unitFrom("/etc/systemd/system/"+name, name, exe)
}

// unitFrom is unit with a unit file of the caller's choice.
func (h *certHost) unitFrom(fragment, name, exe string) int {
	h.pid++
	h.start(fakeProcess{pid: h.pid, exe: exe, cgroup: "/system.slice/" + name})
	h.list += name + " loaded active running x\n"
	h.show += shown(name, "active", "running", fragment, "UnitFileState=enabled")
	return h.pid
}

// down tells systemd about a unit that does not run.
func (h *certHost) down(name, enabled, kind string) {
	h.list += name + " loaded inactive dead x\n"
	h.show += shown(name, "inactive", "dead", "/etc/systemd/system/"+name, "UnitFileState="+enabled, "Type="+kind)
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

// serve accepts connections on an IPv4 loopback port until the test ends, and
// reports the port as listened on by pid on every IPv4 address.
func (h *certHost) serve(pid int, handle func(net.Conn)) *endpoint {
	h.t.Helper()
	e := h.serveOn("127.0.0.1:0", handle)
	if pid > 0 {
		h.listens(pid, "tcp", "0.0.0.0:"+e.port)
	}
	return e
}

func (h *certHost) serveOn(address string, handle func(net.Conn)) *endpoint {
	h.t.Helper()
	ln, err := net.Listen("tcp", address)
	if err != nil {
		h.t.Skipf("cannot listen on %s: %v", address, err)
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
	return e
}

// presenting answers a connection with the certificate that covers the name
// asked for, and with the first one for any other name, as a server with a
// default host does.
func presenting(certs ...*issued) func(net.Conn) {
	config := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		for _, c := range certs {
			leaf, _ := x509.ParseCertificate(c.tls.Certificate[0])
			if leaf.VerifyHostname(hello.ServerName) == nil {
				return &c.tls, nil
			}
		}
		return &certs[0].tls, nil
	}}
	return func(conn net.Conn) {
		server := tls.Server(conn, config)
		if server.Handshake() == nil {
			_, _ = io.Copy(io.Discard, server) // until the client's close_notify
		}
	}
}

func (h *certHost) serveTLS(pid int, certs ...*issued) *endpoint {
	return h.serve(pid, presenting(certs...))
}

// silent accepts and never says a word, as a proxy does that hides from
// probes.
func silent(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) }

// plain answers the way an HTTP server answers a TLS hello.
func plain(conn net.Conn) {
	_, _ = conn.Read(make([]byte, 512))
	_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
}

// refusing ends every handshake with an alert, as a server does that knows
// none of the names.
func refusing(conn net.Conn) {
	_ = tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errors.New("unknown name")
	}}).Handshake()
}

// lineageRow is one lineage as the batch describes it.
type lineageRow struct {
	model.GraphEntity
	cert      *certLeaf
	renewal   certRenewal
	consumers *certConsumers // nil for a lineage listed without its facts
	links     []string       // "service how port current"
}

// is reports the answer about who serves the lineage: "" for checked, the
// reason otherwise, "bare" for a lineage without facts.
func (r lineageRow) is() string {
	switch {
	case r.consumers == nil:
		return "bare"
	case r.consumers.Checked != (r.consumers.Reason == ""):
		return fmt.Sprintf("inconsistent %+v", *r.consumers)
	}
	return r.consumers.Reason
}

func (h *certHost) collect(at time.Time) (model.FactBatch, error) {
	h.explain.Reset()
	return h.certs.Collect(context.Background(), "node-1", at, NewCommandCache(h.command))
}

// scan returns the lineages by "manager/name", after checking the batch
// against the server's limits and for everything that must not leave the node.
func (h *certHost) scan(at time.Time) map[string]lineageRow {
	h.t.Helper()
	batch, err := h.collect(at)
	if err != nil {
		h.t.Fatal(err)
	}
	return lineageRows(h.t, batch)
}

// lineageRows returns the lineages of a batch by "manager/name".
func lineageRows(t *testing.T, batch model.FactBatch) map[string]lineageRow {
	t.Helper()
	raw, _ := json.Marshal(batch)
	for _, banned := range []string{secretMarker, "/etc/", "/root", "/var/", "/usr/", ".pem", ".conf", "127.0.0.1", "token"} {
		if strings.Contains(string(raw), banned) {
			t.Fatalf("%q is in the batch: %s", banned, raw)
		}
	}
	out := map[string]lineageRow{}
	byID := lineageRowsOf(t, batch)
	for _, e := range batch.Entities {
		key := e.Labels["manager"] + "/" + e.Name
		for n := 2; out[key].ID != ""; n++ { // two targets may show one name
			key = fmt.Sprintf("%s/%s#%d", e.Labels["manager"], e.Name, n)
		}
		out[key] = byID[e.ID]
	}
	return out
}

// lineageRowsOf returns the lineages of a batch by id, after checking the
// batch against the server's limits.
func lineageRowsOf(t *testing.T, batch model.FactBatch) map[string]lineageRow {
	t.Helper()
	assertValidGraphBatch(t, batch)
	batch.Hash = strings.Repeat("0", 64)
	if raw, _ := json.Marshal(batch); len(raw) > 3<<19 {
		t.Fatalf("the batch is %d bytes", len(raw))
	}
	out := map[string]lineageRow{}
	for _, e := range batch.Entities {
		if _, dup := out[e.ID]; dup || e.Kind != "cert" || !strings.HasPrefix(e.ID, "cert:node-1/lineage/"+e.Labels["manager"]+"/") {
			t.Fatalf("entity %+v", e)
		}
		out[e.ID] = lineageRow{GraphEntity: e}
	}
	for _, f := range batch.Facts {
		r, ok := out[f.Entity]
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
		if err != nil || !ok || f.TTLSec != 3600 {
			t.Fatal(f, err)
		}
		out[f.Entity] = r
	}
	seqs := map[int]bool{}
	for _, e := range batch.Edges {
		r, ok := out[e.To]
		if !ok || e.Rel != "secured_by" || !strings.HasPrefix(e.From, "service:node-1/") || seqs[e.Seq] {
			t.Fatalf("edge %+v", e)
		}
		seqs[e.Seq] = true
		r.links = append(r.links, strings.TrimSpace(strings.Join([]string{strings.TrimPrefix(e.From, "service:node-1/"), e.Attrs["how"], e.Attrs["port"], e.Attrs["current"]}, " ")))
		out[e.To] = r
	}
	for id, r := range out {
		slices.Sort(r.links)
		out[id] = r
	}
	return out
}

// issueLeaf is what the collector reads from a certificate made for a test.
func issueLeaf(t *testing.T, notBefore time.Time, subject string, names ...string) *certLeaf {
	t.Helper()
	cert, err := x509.ParseCertificate(issueFrom(t, notBefore, subject, names...).tls.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return newCertLeaf(cert)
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
// store, and a listener that is not TLS at all. Every service answers, so the
// lineage whose host name moved away reads as served by nobody.
func TestLineagesAreFoundWithTheirRenewalAndTheirConsumers(t *testing.T) {
	h := newCertHost(t)
	site := issue(t, issuedAt, "site.example.net", "www.example.net")
	moved := issue(t, issuedAt, "moved.example.net")
	dns := issue(t, issuedAt, "dns.example.org")
	blog := issue(t, issuedAt, "blog.example.com")
	h.certbot("site.example.net", site, "nginx")
	h.certbot("moved.example.net", moved, secretMarker)
	h.acme("dns.example.org_ecc", dns, "dns_cf")
	h.caddy("acme-v02.api.letsencrypt.org-directory", "blog.example.com", blog)
	h.file("/var/spool/cron/crontabs/root", "# m h dom mon dow command\n31 0 * * * \"/root/.acme.sh\"/acme.sh --cron --home \"/root/.acme.sh\" --token "+secretMarker+" > /dev/null\n")

	fallback := issue(t, issuedAt, "default.invalid")
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), fallback, site)
	dnsproxy := h.unit("dnsproxy.service", "/usr/local/bin/dnsproxy")
	dot, doh := h.serveTLS(dnsproxy, dns), h.serveTLS(dnsproxy, dns)
	h.listens(dnsproxy, "udp", "*:53")
	caddyPID := h.unit("caddy.service", "/usr/bin/caddy")
	caddy := h.serveTLS(caddyPID, fallback, blog)
	web := h.serve(h.unit("app.service", "/opt/app"), plain)
	h.file("/etc/nginx/nginx.conf", "http {\n include /etc/nginx/sites-enabled/*;\n}\n")
	h.file("/etc/nginx/sites-enabled/site", "server {\n listen 443 ssl;\n server_name site.example.net;\n ssl_certificate /etc/letsencrypt/live/site.example.net/fullchain.pem;\n"+
		" ssl_certificate_key /etc/letsencrypt/live/site.example.net/privkey.pem;\n location /"+secretMarker+" { return 204; }\n}\n")

	got := h.scan(scanTime)
	if len(got) != 4 {
		t.Fatalf("got %v", got)
	}
	for key, want := range map[string]lineageRow{
		"certbot/site.example.net":  {renewal: certRenewal{Manager: "certbot", Authenticator: "nginx"}, links: []string{"systemd/nginx.service handshake " + nginx.port + " true"}},
		"certbot/moved.example.net": {renewal: certRenewal{Manager: "certbot"}},
		"acme.sh/dns.example.org_ecc": {renewal: certRenewal{Manager: "acme.sh", Authenticator: "dns_cf"},
			links: []string{"systemd/dnsproxy.service handshake " + dot.port + " true", "systemd/dnsproxy.service handshake " + doh.port + " true"}},
		"caddy/blog.example.com": {renewal: certRenewal{Manager: "caddy"}, links: []string{"systemd/caddy.service handshake " + caddy.port + " true"}},
	} {
		r := got[key]
		slices.Sort(want.links)
		if fmt.Sprint(r.links) != fmt.Sprint(want.links) || r.renewal.Authenticator != want.renewal.Authenticator || r.renewal.Manager != want.renewal.Manager ||
			r.renewal.Scheduled == nil || !*r.renewal.Scheduled || r.is() != "" || r.Labels["issuer"] != "Test CA" {
			t.Errorf("%s: %+v, %q, scheduled %v\n%s", key, r, r.is(), r.renewal.Scheduled, h.explain.String())
		}
	}
	if c := got["certbot/site.example.net"].cert; c.SHA256 != site.sha || fmt.Sprint(c.DNSNames) != "[site.example.net www.example.net]" || c.SubjectCN != "site.example.net" ||
		c.IssuerCN != "Test CA" || !c.NotAfter.Equal(issuedAt.Add(90*24*time.Hour)) || !c.NotBefore.Equal(issuedAt) {
		t.Errorf("tls.cert: %+v", c)
	}
	if n, _ := web.count(); n != 1 {
		t.Errorf("a listener that showed it does not speak TLS was asked %d times", n)
	}
	if h.explain.Len() != 0 {
		t.Errorf("nothing was left open, and yet: %s", h.explain.String())
	}

	// Nothing schedules a renewal any more.
	h.timers = "ActiveState=inactive\n\nActiveState=inactive\n\nActiveState=inactive\n"
	h.file("/var/spool/cron/crontabs/root", "# 31 0 * * * /root/.acme.sh/acme.sh --cron\n")
	if err := os.RemoveAll(filepath.Join(h.proc, strconv.Itoa(caddyPID))); err != nil {
		t.Fatal(err)
	}
	got = h.scan(scanTime.Add(10 * time.Minute))
	for _, key := range []string{"certbot/site.example.net", "acme.sh/dns.example.org_ecc", "caddy/blog.example.com"} {
		if s := got[key].renewal.Scheduled; s == nil || *s {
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

	if keys := h.keysOpened(); len(keys) != 0 {
		t.Errorf("private keys were opened: %v", keys)
	}
	for _, path := range h.opened {
		if base := filepath.Base(path); base == "account.conf" || strings.HasSuffix(base, ".json") {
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

	// certbot renews with one more name, and nobody reloads nginx.
	renewed := issue(t, scanTime, "site.example.net", "www.example.net")
	h.certbot("site.example.net", renewed, "nginx")
	got := h.scan(scanTime.Add(10 * time.Minute))["certbot/site.example.net"]
	if fmt.Sprint(got.links) != "["+link+"false]" || got.cert.SHA256 != renewed.sha {
		t.Errorf("after the renewal: %+v", got)
	}
	if n, _ := nginx.count(); n != 3 {
		t.Errorf("a changed lineage must be asked for again, name by name: %d connections", n)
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
	if r := got["certbot/app.example.net"]; len(r.links) != 0 || r.is() != "" {
		t.Errorf("the one that is not must not read as a copy of the other: %+v, %q", r, r.is())
	}
}

func TestABrokenCertificateFileIsReportedAsOne(t *testing.T) {
	h := newCertHost(t)
	good := issue(t, issuedAt, "good.example.net")
	h.certbot("good.example.net", good, "nginx")
	h.certbot("broken.example.net", issue(t, issuedAt, "broken.example.net"), "nginx")
	h.file("/etc/letsencrypt/archive/broken.example.net/cert1.pem", "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
	h.acme("empty.example.net_ecc", issue(t, issuedAt, "empty.example.net"), "no")
	h.file("/root/.acme.sh/empty.example.net_ecc/empty.example.net.cer", "")
	// A link that leads to the key, and a key in front of the certificate.
	h.certbot("linked.example.net", issue(t, issuedAt, "linked.example.net"), "nginx")
	live := filepath.Join(h.root, "/etc/letsencrypt/live/linked.example.net/cert.pem")
	if err := os.Remove(live); err != nil {
		t.Fatal(err)
	}
	h.link("../../archive/linked.example.net/privkey1.pem", "/etc/letsencrypt/live/linked.example.net/cert.pem")
	bundle := issue(t, issuedAt, "bundle.example.net")
	h.acme("bundle.example.net_ecc", bundle, "no")
	h.file("/root/.acme.sh/bundle.example.net_ecc/bundle.example.net.cer", string(bundle.key)+string(bundle.pem))

	got := h.scan(scanTime)
	for _, key := range []string{"certbot/broken.example.net", "acme.sh/empty.example.net_ecc", "certbot/linked.example.net", "acme.sh/bundle.example.net_ecc"} {
		if r, ok := got[key]; !ok || r.cert != nil || r.is() != "certificate_unreadable" || r.renewal.Manager == "" {
			t.Errorf("%s: %+v, %q", key, r, r.is())
		}
	}
	if r := got["certbot/good.example.net"]; r.cert == nil || r.is() != "" {
		t.Errorf("the lineage next to it: %+v, %q", r, r.is())
	}
	if a := got["acme.sh/empty.example.net_ecc"].renewal.Authenticator; a != "standalone" {
		t.Errorf("authenticator %q", a)
	}
	// The bundle cannot be told from a certificate before it is read. The
	// key behind the link can, by where the link leads.
	if keys := h.keysOpened(); fmt.Sprint(keys) != "[bundle.example.net.cer]" {
		t.Errorf("private keys were opened: %v", keys)
	}
}

func TestANodeWithoutCertificatesReportsNoneAndAsksNobody(t *testing.T) {
	h := newCertHost(t)
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), issue(t, issuedAt, "site.example.net"))
	h.file("/etc/nginx/nginx.conf", "events {}\n")
	batch, err := h.collect(scanTime)
	if n, _ := nginx.count(); err != nil || len(batch.Entities)+len(batch.Edges)+len(batch.Facts) != 0 || n != 0 || len(h.opened) != 0 {
		t.Errorf("batch %+v, err %v, %d connections, opened %v", batch, err, n, h.opened)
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
	if r := got["caddy/wildcard_.internal"]; r.is() != "wildcard" {
		t.Errorf("a server may hold a wildcard for a name nobody here can guess: %q", r.is())
	}
}

func TestTargets(t *testing.T) {
	h := newCertHost(t)
	site, outside := issue(t, issuedAt, "site.example.net"), issue(t, issuedAt, "notes.example.com")
	h.certbot("site.example.net", site, "nginx")
	web := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), site)
	a, b := h.serveTLS(0, outside), h.serveTLS(0, issue(t, issuedAt, "notes.example.com"))
	gone := h.serve(0, silent)
	h.certs.Targets = ParseCertTargets("127.0.0.1:" + a.port + "@notes.example.com, 127.0.0.1:" + b.port + "@notes.example.com,127.0.0.1:" + web.port + "@site.example.net,127.0.0.1:" + gone.port)
	h.certs.handshakeTimeout = 150 * time.Millisecond

	got := h.scan(scanTime)
	if len(got) != 4 {
		t.Fatalf("a target that serves a lineage of this host is that lineage: %v", got)
	}
	one, other := got["target/notes.example.com"], got["target/notes.example.com#2"]
	if one.cert == nil || other.cert == nil || one.ID == other.ID || one.cert.SHA256 == other.cert.SHA256 || one.renewal != (certRenewal{Manager: "target"}) || one.is() != "target" {
		t.Errorf("two targets with one name: %+v and %+v", one, other)
	}
	for key, r := range got {
		if strings.HasPrefix(key, "target/endpoint-") && (r.cert != nil || r.is() != "no_answer") {
			t.Errorf("a target that does not answer: %+v", r)
		}
	}
}
