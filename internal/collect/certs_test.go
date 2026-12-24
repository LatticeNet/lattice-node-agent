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
	"encoding/binary"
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
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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

// authority signs the certificates of a test. A CA signs with several
// intermediates in turn; two of one organisation are one issuer.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var (
	serial      int64
	authorities = map[string]*authority{}
)

func authorityOf(t *testing.T, organisation, name string) *authority {
	t.Helper()
	if a := authorities[organisation+"/"+name]; a != nil {
		return a
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := &authority{key: key, cert: &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{organisation}, CommonName: name}}}
	authorities[organisation+"/"+name] = a
	return a
}

// issue makes a certificate of the CA the tests' managers use.
func issue(t *testing.T, notBefore time.Time, names ...string) *issued {
	t.Helper()
	return issueBy(t, authorityOf(t, "Test Encrypt", "T1"), notBefore, names[0], names...)
}

// issueBy makes a certificate signed by ca, or by itself when ca is nil.
func issueBy(t *testing.T, ca *authority, notBefore time.Time, subject string, names ...string) *issued {
	t.Helper()
	return mint(t, ca, &x509.Certificate{
		Subject: pkix.Name{CommonName: subject}, DNSNames: names, NotBefore: notBefore, NotAfter: notBefore.Add(90 * 24 * time.Hour),
	})
}

// mint signs tmpl with ca, or with its own key when ca is nil.
func mint(t *testing.T, ca *authority, tmpl *x509.Certificate) *issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial++
	tmpl.SerialNumber = big.NewInt(serial + 1)
	parent, signer := tmpl, key
	if ca != nil {
		parent, signer = ca.cert, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c := &issued{key: append([]byte(secretMarker+"\n"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)}
	c.tls.PrivateKey = key
	return c.of(der)
}

// of makes c the certificate with these bytes.
func (c *issued) of(der []byte) *issued {
	sum := sha256.Sum256(der)
	c.pem = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	c.tls.Certificate = [][]byte{der}
	c.sha = hex.EncodeToString(sum[:])
	return c
}

// endingInYear10000 makes a certificate that ends in the last second of the
// year 9999, written in a time zone an hour behind UTC. A certificate may
// say that, and JSON has no way to write the moment.
func endingInYear10000(t *testing.T, name string) *issued {
	t.Helper()
	c := mint(t, authorityOf(t, "Test Encrypt", "T1"), &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: issuedAt, NotAfter: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	})
	der := c.tls.Certificate[0]
	// The signature is wrong afterwards, which nobody here checks. The
	// three lengths around the date grow by the four bytes of the zone.
	at := bytes.Index(der, []byte("\x18\x0f99991231235959Z"))
	if at < 17 || der[at-17] != 0x30 || der[1] != 0x82 {
		t.Fatalf("the certificate is not laid out as expected: % x", der[:min(len(der), 80)])
	}
	der = slices.Concat(der[:at], []byte("\x18\x1399991231235959-0100"), der[at+17:])
	for _, length := range []int{1, 5, at - 16} { // of the certificate, of what is signed, of the two dates
		switch {
		case der[length] == 0x82:
			binary.BigEndian.PutUint16(der[length+1:], binary.BigEndian.Uint16(der[length+1:])+4)
		case der[length] == 0x81 && der[length+1] < 252:
			der[length+1] += 4
		case der[length] < 124:
			der[length] += 4
		default:
			t.Fatalf("the length at %d does not take four more: % x", length, der[:min(len(der), 80)])
		}
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil || leaf.NotAfter.UTC().Year() != 10000 {
		t.Fatalf("the certificate does not parse as one that ends in the year 10000: %v", err)
	}
	return c.of(der)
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
	// asking is how many handshakes are under way at a port, peak the most there
	// were. The client counts: a server learns of the end of one only later.
	asking, peak map[string]int
}

func (h *certHost) command(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && slices.Contains(args, "certbot.timer") {
		return []byte(h.timers), h.timersErr
	}
	return h.run(ctx, name, args...)
}

func newCertHost(t *testing.T) *certHost {
	h := &certHost{host: newHost(t), root: t.TempDir(), pid: 100, asking: map[string]int{}, peak: map[string]int{}}
	h.certs = &CertCollector{Roster: h.roster, Root: h.root, Wait: true, handshakeTimeout: 150 * time.Millisecond,
		interfaceAddrs: func() ([]net.Addr, error) { return nil, nil }}
	h.certs.opened = func(path string) {
		h.mu.Lock()
		h.opened = append(h.opened, path)
		h.mu.Unlock()
	}
	h.certs.handshake = func(ctx context.Context, address, name string) (*x509.Certificate, error) {
		h.mu.Lock()
		h.asked = append(h.asked, address+" "+name)
		_, port, _ := net.SplitHostPort(address)
		h.asking[port]++
		h.peak[port] = max(h.peak[port], h.asking[port])
		h.mu.Unlock()
		defer func() {
			h.mu.Lock()
			h.asking[port]--
			h.mu.Unlock()
		}()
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

// link replaces whatever is at path with a link to target.
func (h *certHost) link(target, path string) {
	h.t.Helper()
	full := filepath.Join(h.root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.t.Fatal(err)
	}
	_ = os.Remove(full)
	if err := os.Symlink(target, full); err != nil {
		h.t.Fatal(err)
	}
}

// pipe replaces whatever is at path with a FIFO, which blocks whoever opens
// it the usual way.
func (h *certHost) pipe(path string) {
	h.t.Helper()
	full := filepath.Join(h.root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.t.Fatal(err)
	}
	_ = os.RemoveAll(full)
	if err := syscall.Mkfifo(full, 0o644); err != nil {
		h.t.Skip(err)
	}
}

// openedNames lists the base names of the files that were opened, and those
// among them that hold a private key. Whatever was opened must be a regular
// file.
func (h *certHost) openedNames() (names, keys []string) {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, path := range h.opened {
		names = append(names, filepath.Base(path))
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
			h.t.Errorf("%s was opened and is no regular file", filepath.Base(path))
			continue
		}
		if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "PRIVATE KEY") {
			keys = append(keys, filepath.Base(path))
		}
	}
	return names, keys
}

// certbot lays a lineage out the way certbot does, links included.
func (h *certHost) certbot(name string, c *issued) {
	h.t.Helper()
	archive := "/etc/letsencrypt/archive/" + name
	h.file(archive+"/cert1.pem", string(c.pem))
	h.file(archive+"/fullchain1.pem", string(c.pem))
	h.file(archive+"/privkey1.pem", string(c.key))
	for _, f := range []string{"cert", "fullchain", "privkey"} {
		h.link("../../archive/"+name+"/"+f+"1.pem", "/etc/letsencrypt/live/"+name+"/"+f+".pem")
	}
	h.file("/etc/letsencrypt/live/README", "This directory contains your keys and certificates.\n")
	h.file("/etc/letsencrypt/renewal/"+name+".conf", "[renewalparams]\naccount = "+secretMarker+"\nauthenticator = nginx\n")
}

// acme lays a lineage out the way acme.sh does, next to its other directories.
func (h *certHost) acme(dir string, c *issued) {
	h.t.Helper()
	domain := strings.TrimSuffix(dir, "_ecc")
	base := "/root/.acme.sh/" + dir + "/" + domain
	h.file(base+".cer", string(c.pem))
	h.file(base+".key", string(c.key))
	h.file("/root/.acme.sh/"+dir+"/fullchain.cer", string(c.pem))
	h.file(base+".conf", "Le_Domain='"+domain+"'\nLe_ReloadCmd='systemctl restart dnsproxy --token "+secretMarker+"'\n")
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
	host *certHost
	port string

	mu          sync.Mutex
	connections int
}

func (e *endpoint) count() (connections, peak int) {
	e.host.mu.Lock()
	peak = e.host.peak[e.port]
	e.host.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.connections, peak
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
	e := &endpoint{host: h, port: port}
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

// lineageRow is one lineage as the batch describes it.
type lineageRow struct {
	model.GraphEntity
	cert    *certLeaf
	renewal certRenewal
	links   []string // "service how port current"
}

func (h *certHost) collect(at time.Time) (model.FactBatch, error) {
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

func lineageRows(t *testing.T, batch model.FactBatch) map[string]lineageRow {
	t.Helper()
	assertValidGraphBatch(t, batch)
	batch.Hash = strings.Repeat("0", 64)
	raw, _ := json.Marshal(batch)
	for _, banned := range []string{secretMarker, "/etc/", "/root", "/var/", "/usr/", ".pem", ".conf", "127.0.0.1", "token"} {
		if strings.Contains(string(raw), banned) {
			t.Fatalf("%q is in the batch: %s", banned, raw)
		}
	}
	if len(raw) > 3<<19 {
		t.Fatalf("the batch is %d bytes", len(raw))
	}
	byID := map[string]lineageRow{}
	for _, e := range batch.Entities {
		if _, dup := byID[e.ID]; dup || e.Kind != "cert" || !strings.HasPrefix(e.ID, "cert:node-1/lineage/"+e.Labels["manager"]+"/") {
			t.Fatalf("entity %+v", e)
		}
		byID[e.ID] = lineageRow{GraphEntity: e}
	}
	for _, f := range batch.Facts {
		r, ok := byID[f.Entity]
		var err error
		switch f.Key {
		case "tls.cert":
			err = json.Unmarshal(f.Value, &r.cert)
		case "tls.renewal":
			err = json.Unmarshal(f.Value, &r.renewal)
		default: // tls.consumers among them: nothing is said about who does not use a certificate
			t.Fatalf("fact key %s", f.Key)
		}
		if err != nil || !ok || f.TTLSec != 3600 {
			t.Fatal(f, err)
		}
		byID[f.Entity] = r
	}
	seqs := map[int]bool{}
	for _, e := range batch.Edges {
		r, ok := byID[e.To]
		if !ok || e.Rel != "secured_by" || !strings.HasPrefix(e.From, "service:node-1/") || seqs[e.Seq] {
			t.Fatalf("edge %+v", e)
		}
		seqs[e.Seq] = true
		r.links = append(r.links, strings.TrimSpace(strings.Join([]string{strings.TrimPrefix(e.From, "service:node-1/"), e.Attrs["how"], e.Attrs["port"], e.Attrs["current"]}, " ")))
		byID[e.To] = r
	}
	out := map[string]lineageRow{}
	for _, e := range batch.Entities {
		r := byID[e.ID]
		if r.renewal.Manager != e.Labels["manager"] {
			t.Fatalf("%s has no tls.renewal", e.ID)
		}
		slices.Sort(r.links)
		key := e.Labels["manager"] + "/" + e.Name
		for n := 2; out[key].ID != ""; n++ { // two targets may show one name
			key = fmt.Sprintf("%s/%s#%d", e.Labels["manager"], e.Name, n)
		}
		out[key] = r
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

var (
	issuedAt = scanTime.Add(-20 * 24 * time.Hour)
	// publicFileRe is what may be opened at all: one public file per
	// lineage, and the crontabs.
	publicFileRe = regexp.MustCompile(`^(cert[0-9]+\.pem|.+\.cer|.+\.crt|root|crontab)$`)
)

// The fleet in one host: certbot with its timer, acme.sh with its cron line
// and a certificate dnsproxy serves on two ports, caddy with its own store, a
// listener that is not TLS at all, and a lineage whose host name moved away.
func TestLineagesAreFoundWithTheirRenewalAndTheirLinks(t *testing.T) {
	h := newCertHost(t)
	site := issue(t, issuedAt, "site.example.net", "www.example.net")
	dns := issue(t, issuedAt, "dns.example.org")
	blog := issue(t, issuedAt, "blog.example.com")
	h.certbot("site.example.net", site)
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"))
	h.acme("dns.example.org_ecc", dns)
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
	// nginx names its certificate and its key; neither file is read for that.
	h.file("/etc/nginx/nginx.conf", "http { server { listen 443 ssl; ssl_certificate /etc/letsencrypt/live/site.example.net/fullchain.pem;\n"+
		" ssl_certificate_key /etc/letsencrypt/live/site.example.net/privkey.pem; } }\n")

	got := h.scan(scanTime)
	if len(got) != 4 {
		t.Fatalf("got %v", got)
	}
	for key, links := range map[string][]string{
		"certbot/site.example.net":    {"systemd/nginx.service handshake " + nginx.port + " true"},
		"certbot/moved.example.net":   nil,
		"acme.sh/dns.example.org_ecc": {"systemd/dnsproxy.service handshake " + dot.port + " true", "systemd/dnsproxy.service handshake " + doh.port + " true"},
		"caddy/blog.example.com":      {"systemd/caddy.service handshake " + caddy.port + " true"},
	} {
		r := got[key]
		slices.Sort(links)
		if fmt.Sprint(r.links) != fmt.Sprint(links) || r.renewal.Scheduled == nil || !*r.renewal.Scheduled || r.Labels["issuer"] != "T1" {
			t.Errorf("%s: %+v, scheduled %v", key, r, r.renewal.Scheduled)
		}
	}
	if c := got["certbot/site.example.net"].cert; c.SHA256 != site.sha || fmt.Sprint(c.DNSNames) != "[site.example.net www.example.net]" || c.SubjectCN != "site.example.net" ||
		c.IssuerCN != "T1" || !c.NotAfter.Equal(issuedAt.Add(90*24*time.Hour)) || !c.NotBefore.Equal(issuedAt) {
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

	names, keys := h.openedNames()
	if len(keys) != 0 {
		t.Errorf("private keys were opened: %v", keys)
	}
	for _, name := range names {
		if !publicFileRe.MatchString(name) {
			t.Errorf("%s was opened", name)
		}
	}
}

// Seen on a node: a certbot lineage that expired months ago, with its files
// under live and archive and no renewal file. certbot's timer runs and does
// not renew it.
func TestACertbotLineageWithoutItsRenewalFileIsNotScheduled(t *testing.T) {
	h := newCertHost(t)
	h.certbot("site.example.net", issue(t, issuedAt, "site.example.net"))
	h.certbot("old.example.net", issue(t, scanTime.Add(-190*24*time.Hour), "old.example.net"))
	if err := os.Remove(filepath.Join(h.root, certbotRenewalDir, "old.example.net.conf")); err != nil {
		t.Fatal(err)
	}
	got := h.scan(scanTime)
	if kept, left := got["certbot/site.example.net"].renewal.Scheduled, got["certbot/old.example.net"].renewal.Scheduled; kept == nil || !*kept || left == nil || *left {
		t.Errorf("with its renewal file %v, without %v", kept, left)
	}
	if c := got["certbot/old.example.net"].cert; c == nil || !c.NotAfter.Before(scanTime) {
		t.Errorf("the expired certificate is still reported: %+v", c)
	}
}

func TestAnEarlierIssueStillServedIsNotCurrent(t *testing.T) {
	h := newCertHost(t)
	old := issue(t, issuedAt, "site.example.net")
	h.certbot("site.example.net", old)
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), old)
	link := "systemd/nginx.service handshake " + nginx.port + " "
	if got := h.scan(scanTime)["certbot/site.example.net"]; fmt.Sprint(got.links) != "["+link+"true]" {
		t.Fatalf("before the renewal: %+v", got)
	}
	// certbot renews with one more name, the CA signs with its other
	// intermediate, and nobody reloads nginx.
	renewed := issueBy(t, authorityOf(t, "Test Encrypt", "T2"), scanTime, "site.example.net", "site.example.net", "www.example.net")
	h.certbot("site.example.net", renewed)
	got := h.scan(scanTime.Add(10 * time.Minute))["certbot/site.example.net"]
	if fmt.Sprint(got.links) != "["+link+"false]" || got.cert.SHA256 != renewed.sha {
		t.Errorf("after the renewal: %+v", got)
	}
}

// Two lineages hold one name, as certbot leaves them when a request is made a
// second time with other names, and a service still presents a certificate
// from before both were renewed. It may be an earlier issue of either.
func TestAnEarlierIssueOfTwoLineagesIsALinkToNeither(t *testing.T) {
	h := newCertHost(t)
	old := issue(t, issuedAt.Add(-80*24*time.Hour), "site.example.net")
	h.certbot("site.example.net", issue(t, issuedAt, "site.example.net"))
	h.certbot("site.example.net-0001", issue(t, issuedAt.Add(time.Hour), "site.example.net", "www.example.net"))
	h.certbot("api.example.net", issue(t, issuedAt, "api.example.net"))
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), old, issue(t, issuedAt.Add(-80*24*time.Hour), "api.example.net"))
	got := h.scan(scanTime)
	for _, key := range []string{"certbot/site.example.net", "certbot/site.example.net-0001"} {
		if r := got[key]; len(r.links) != 0 {
			t.Errorf("%s: %v", key, r.links)
		}
	}
	if r := got["certbot/api.example.net"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+nginx.port+" false]" {
		t.Errorf("the earlier issue of one lineage: %v", r.links)
	}
}

// A certificate somebody signed with its own key is never an earlier issue,
// whatever it says about who issued it.
func TestASelfSignedCertificateIsNoEarlierIssue(t *testing.T) {
	h := newCertHost(t)
	ca := authorityOf(t, "Test Encrypt", "T1")
	h.certbot("hub.example.net", issue(t, issuedAt, "hub.example.net"))
	hub := h.serveTLS(h.unit("transit-hub.service", "/opt/hub"), mint(t, nil, &x509.Certificate{
		Subject: ca.cert.Subject, DNSNames: []string{"hub.example.net"}, NotBefore: issuedAt.Add(-time.Hour), NotAfter: issuedAt.Add(24 * time.Hour),
	}))
	if r := h.scan(scanTime)["certbot/hub.example.net"]; len(r.links) != 0 {
		t.Errorf("links %v", r.links)
	}
	if n, _ := hub.count(); n != 1 {
		t.Errorf("%d connections", n)
	}
}

// Between a renewal and the next pass the answers are those given before the
// renewal. They still show a use. They do not show whether the service has
// picked the new file up.
func TestAnAnswerFromBeforeARenewalDoesNotSayCurrent(t *testing.T) {
	h := newCertHost(t)
	old := issue(t, issuedAt, "site.example.net")
	h.certbot("site.example.net", old)
	var reloaded atomic.Pointer[issued]
	reloaded.Store(old)
	nginx := h.serve(h.unit("nginx.service", "/usr/sbin/nginx"), func(conn net.Conn) { presenting(reloaded.Load())(conn) })
	link := "systemd/nginx.service handshake " + nginx.port
	links := func(after time.Duration) string {
		t.Helper()
		return fmt.Sprint(h.scan(scanTime.Add(after))["certbot/site.example.net"].links)
	}
	if got := links(0); got != "["+link+" true]" {
		t.Fatal(got)
	}
	// certbot renews and its hook reloads nginx, five minutes after a pass.
	renewed := issue(t, scanTime, "site.example.net")
	h.certbot("site.example.net", renewed)
	reloaded.Store(renewed)
	if got := links(5 * time.Minute); got != "["+link+"]" {
		t.Errorf("before the next pass: %s", got)
	}
	if got := links(10 * time.Minute); got != "["+link+" true]" {
		t.Errorf("after the next pass: %s", got)
	}
}

// A certificate may carry a date that JSON cannot. That costs the certificate
// its facts and nobody else anything.
func TestADateThatCannotBeWrittenCostsOneCertificate(t *testing.T) {
	h := newCertHost(t)
	far := endingInYear10000(t, "far.example.net")
	h.certbot("far.example.net", far)
	h.certbot("site.example.net", issue(t, issuedAt, "site.example.net"))
	at := h.serveTLS(0, endingInYear10000(t, "notes.example.com"))
	h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), far)
	h.certs.Targets = ParseCertTargets("127.0.0.1:" + at.port + "@notes.example.com")
	got := h.scan(scanTime)
	if len(got) != 3 || got["certbot/site.example.net"].cert == nil {
		t.Fatalf("got %v", got)
	}
	for _, key := range []string{"certbot/far.example.net", "target/notes.example.com"} {
		if r, listed := got[key]; !listed || r.cert != nil || len(r.links) != 0 {
			t.Errorf("%s: listed %v, %+v", key, listed, r)
		}
	}
}

// Seen on a node: a service on its own port with a self-signed certificate for
// the name of a lineage, made 46 minutes after the lineage's file. It was
// reported as an older copy of it.
func TestACertificateOfAnotherOriginIsNoLink(t *testing.T) {
	file := issue(t, issuedAt, "hub.example.net", "www.example.net")
	for name, served := range map[string]*issued{
		"self-signed, made 46 minutes later": issueBy(t, nil, issuedAt.Add(46*time.Minute), "hub.example.net", "hub.example.net"),
		"self-signed, made earlier":          issueBy(t, nil, issuedAt.Add(-time.Hour), "hub.example.net", "hub.example.net"),
		"of another CA, made earlier":        issueBy(t, authorityOf(t, "Other Trust", "O1"), issuedAt.Add(-time.Hour), "hub.example.net", "hub.example.net"),
		"of the same CA, made later":         issue(t, issuedAt.Add(time.Hour), "hub.example.net"),
		"of the same CA, for other names":    issue(t, issuedAt.Add(-time.Hour), "other.example.net"),
	} {
		t.Run(name, func(t *testing.T) {
			h := newCertHost(t)
			h.certbot("hub.example.net", file)
			hub := h.serveTLS(h.unit("transit-hub.service", "/opt/hub"), served)
			if r := h.scan(scanTime)["certbot/hub.example.net"]; len(r.links) != 0 {
				t.Errorf("links %v", r.links)
			}
			if n, _ := hub.count(); n != 2 {
				t.Errorf("%d connections for two names", n)
			}
		})
	}
}

func TestTwoManagersHoldingOneName(t *testing.T) {
	h := newCertHost(t)
	byCertbot, byAcme := issue(t, issuedAt.Add(24*time.Hour), "app.example.net"), issue(t, issuedAt, "app.example.net")
	h.certbot("app.example.net", byCertbot)
	h.acme("app.example.net_ecc", byAcme)
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), byAcme)
	got := h.scan(scanTime)
	if r := got["acme.sh/app.example.net_ecc"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+nginx.port+" true]" {
		t.Errorf("the one that is served: %+v", r)
	}
	if r := got["certbot/app.example.net"]; len(r.links) != 0 {
		t.Errorf("the other must not read as served in an earlier issue: %v", r.links)
	}
}

// Of a store only the public file of each lineage is opened, under the exact
// name its manager gives it, and only when it is a regular file where the
// manager puts it. What is wrong with one costs the others nothing.
func TestOnlyThePublicFileOfALineageIsOpened(t *testing.T) {
	h := newCertHost(t)
	c := func(name string) *issued { return issue(t, issuedAt, name) }
	h.certbot("good.example.net", c("good.example.net"))
	h.acme("good.example.org_ecc", c("good.example.org"))
	h.caddy("local", "good.example.com", c("good.example.com"))

	h.certbot("to-key.example.net", c("to-key.example.net"))
	h.link("../../archive/to-key.example.net/privkey1.pem", "/etc/letsencrypt/live/to-key.example.net/cert.pem")
	h.certbot("to-chain.example.net", c("to-chain.example.net"))
	h.link("../../archive/to-chain.example.net/fullchain1.pem", "/etc/letsencrypt/live/to-chain.example.net/cert.pem")
	h.certbot("elsewhere.example.net", c("elsewhere.example.net"))
	h.file("/etc/ssl/elsewhere.pem", string(c("elsewhere.example.net").pem))
	h.link("/etc/ssl/elsewhere.pem", "/etc/letsencrypt/live/elsewhere.example.net/cert.pem")
	h.certbot("other-lineage.example.net", c("other-lineage.example.net"))
	h.link("../../archive/good.example.net/cert1.pem", "/etc/letsencrypt/live/other-lineage.example.net/cert.pem")
	h.certbot("garbage.example.net", c("garbage.example.net"))
	h.file("/etc/letsencrypt/archive/garbage.example.net/cert1.pem", "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
	h.certbot("locked.example.net", c("locked.example.net"))
	if err := os.Chmod(filepath.Join(h.root, "/etc/letsencrypt/archive/locked.example.net/cert1.pem"), 0); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(h.root, "/etc/letsencrypt/live/empty.example.net"), 0o755); err != nil {
		t.Fatal(err)
	}

	bundle := c("bundle.example.org")
	h.acme("bundle.example.org_ecc", bundle)
	h.file("/root/.acme.sh/bundle.example.org_ecc/bundle.example.org.cer", string(bundle.key)+string(bundle.pem))
	h.acme("linked.example.org_ecc", c("linked.example.org"))
	h.link("linked.example.org.key", "/root/.acme.sh/linked.example.org_ecc/linked.example.org.cer")
	h.acme("to-chain.example.org_ecc", c("to-chain.example.org"))
	h.link("fullchain.cer", "/root/.acme.sh/to-chain.example.org_ecc/to-chain.example.org.cer")
	h.acme("pipe.example.org_ecc", c("pipe.example.org"))
	h.pipe("/root/.acme.sh/pipe.example.org_ecc/pipe.example.org.cer")
	h.acme("dir.example.org_ecc", c("dir.example.org"))
	_ = os.Remove(filepath.Join(h.root, "/root/.acme.sh/dir.example.org_ecc/dir.example.org.cer"))
	if err := os.Mkdir(filepath.Join(h.root, "/root/.acme.sh/dir.example.org_ecc/dir.example.org.cer"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.pipe("/root/.acme.sh/not-a-directory_ecc")
	h.link("good.example.net", "/etc/letsencrypt/live/linked-directory.example.net")

	done := make(chan map[string]lineageRow, 1)
	go func() { done <- h.scan(scanTime) }()
	var got map[string]lineageRow
	select {
	case got = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the scan waits for somebody to write into a pipe")
	}
	want := map[string]bool{ // whether the certificate is known
		"certbot/good.example.net": true, "acme.sh/good.example.org_ecc": true, "caddy/good.example.com": true,
		"certbot/to-key.example.net": false, "certbot/to-chain.example.net": false, "certbot/elsewhere.example.net": false,
		"certbot/other-lineage.example.net": false, "certbot/garbage.example.net": false, "certbot/locked.example.net": os.Getuid() == 0,
		"certbot/empty.example.net": false, "acme.sh/bundle.example.org_ecc": false, "acme.sh/linked.example.org_ecc": false, "acme.sh/to-chain.example.org_ecc": false,
		"acme.sh/pipe.example.org_ecc": false, "acme.sh/dir.example.org_ecc": false,
	}
	for key, known := range want {
		if r, ok := got[key]; !ok || (r.cert != nil) != known {
			t.Errorf("%s: listed %v, certificate %+v, want known %v", key, ok, r.cert, known)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d lineages, want %d: what is no directory is no lineage", len(got), len(want))
	}
	// The bundle is under the name of a public file and cannot be told from
	// one before it is read. It is the only key that was.
	names, keys := h.openedNames()
	if fmt.Sprint(keys) != "[bundle.example.org.cer]" {
		t.Errorf("private keys were opened: %v", keys)
	}
	for _, name := range names {
		if !publicFileRe.MatchString(name) || strings.Contains(name, "fullchain") {
			t.Errorf("%s was opened", name)
		}
	}
}

func TestAStoreThatCannotBeListedIsAFailure(t *testing.T) {
	t.Run("no permission", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root reads everything")
		}
		h := newCertHost(t)
		h.certbot("site.example.net", issue(t, issuedAt, "site.example.net"))
		live := filepath.Join(h.root, certbotLiveDir)
		if err := os.Chmod(live, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(live, 0o755) })
		if batch, err := h.collect(scanTime); err == nil {
			t.Errorf("an agent without root must not report a host without certificates: %+v", batch)
		}
	})
	t.Run("a pipe in its place", func(t *testing.T) {
		h := newCertHost(t)
		h.pipe(acmeHomeDir)
		done := make(chan error, 1)
		go func() {
			_, err := h.collect(scanTime)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Error("what is no directory was read as a store without certificates")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the scan waits for somebody to write into a pipe")
		}
	})
	t.Run("the cycle is over", func(t *testing.T) {
		h := newCertHost(t)
		h.certbot("site.example.net", issue(t, issuedAt, "site.example.net"))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := h.certs.Collect(ctx, "node-1", scanTime, NewCommandCache(h.command)); !errors.Is(err, context.Canceled) || len(h.opened) != 0 {
			t.Errorf("err %v, %d files opened after the deadline", err, len(h.opened))
		}
	})
}

func TestANodeWithoutCertificatesReportsNoneAndAsksNobody(t *testing.T) {
	h := newCertHost(t)
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), issue(t, issuedAt, "site.example.net"))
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
	got := h.scan(scanTime)
	if r := got["caddy/blog.example.com"]; len(got) != 1 || r.cert.SHA256 != second.sha || *r.renewal.Scheduled {
		t.Errorf("got %v", got)
	}
}

func TestLimits(t *testing.T) {
	t.Run("more lineages than a node reports", func(t *testing.T) {
		h := newCertHost(t)
		for i := range 130 {
			c := issue(t, issuedAt.Add(time.Duration(i)*time.Hour), fmt.Sprintf("h%d.example.net", i))
			h.file(fmt.Sprintf("%s/local/h%d.example.net/h%d.example.net.crt", caddyStoreDir, i, i), string(c.pem))
		}
		h.certs.Targets = ParseCertTargets("127.0.0.1:1@a.example.net,127.0.0.1:2@b.example.net")
		got := h.scan(scanTime)
		if len(got) != maxLineages { // the number at which the server reads a list as cut
			t.Fatalf("got %d lineages", len(got))
		}
		for i := range maxLineages - 2 {
			if r, ok := got[fmt.Sprintf("caddy/h%d.example.net", i)]; !ok || r.cert == nil {
				t.Fatalf("lineage %d is among the first to expire: listed %v, certificate %v", i, ok, r.cert)
			}
		}
	})

	// The server reads a list of maxLineages as cut and anything shorter as
	// whole, so a cut list is never shorter.
	t.Run("a target that presents a lineage takes no place", func(t *testing.T) {
		h := newCertHost(t)
		var all []*issued
		for i := range maxLineages + 1 {
			c := issue(t, issuedAt.Add(time.Duration(i)*time.Hour), fmt.Sprintf("h%d.example.net", i))
			h.file(fmt.Sprintf("%s/local/h%d.example.net/h%d.example.net.crt", caddyStoreDir, i, i), string(c.pem))
			all = append(all, c)
		}
		at := func(c *issued, name string) string { return "127.0.0.1:" + h.serveTLS(0, c).port + "@" + name }
		notes := at(issue(t, issuedAt, "notes.example.com"), "notes.example.com")
		for name, c := range map[string]struct {
			targets []string
			want    []string // listed, and the next lineage is not
		}{
			"a lineage in the list":                    {[]string{at(all[0], "alias.example.net")}, []string{"caddy/h99.example.net"}},
			"twice the same lineage":                   {[]string{at(all[0], "alias.example.net"), at(all[0], "second.example.net")}, []string{"caddy/h99.example.net"}},
			"beside a certificate of its own":          {[]string{at(all[0], "alias.example.net"), notes}, []string{"target/notes.example.com", "caddy/h98.example.net"}},
			"the lineage another target made room for": {[]string{at(all[0], "alias.example.net"), at(all[98], "second.example.net")}, []string{"caddy/h99.example.net"}},
			"a lineage that is cut":                    {[]string{at(all[maxLineages], "alias.example.net")}, []string{"target/alias.example.net", "caddy/h98.example.net"}},
			"a lineage the targets leave no room for":  {[]string{at(all[99], "alias.example.net"), notes}, []string{"target/alias.example.net", "target/notes.example.com", "caddy/h97.example.net"}},
			"targets that do not answer":               {[]string{notes, "127.0.0.1:1@gone.example.com", "127.0.0.1:2@gone.example.org"}, []string{"target/notes.example.com", "caddy/h96.example.net"}},
		} {
			h.certs = &CertCollector{Roster: h.roster, Root: h.root, Wait: true, interfaceAddrs: h.certs.interfaceAddrs, Targets: ParseCertTargets(strings.Join(c.targets, ","))}
			got := h.scan(scanTime)
			if len(got) != maxLineages {
				t.Errorf("%s: %d entities", name, len(got))
			}
			for _, key := range c.want {
				if _, listed := got[key]; !listed {
					t.Errorf("%s: %s is not listed", name, key)
				}
			}
		}
	})

	// The largest batch the caps allow: every field at its longest, in
	// characters JSON writes six times as long, and all the links there may be.
	t.Run("the largest batch", func(t *testing.T) {
		h := newCertHost(t)
		var names []string
		for i := range 90 {
			names = append(names, fmt.Sprintf("%s-%02d.<example>.net", strings.Repeat("&", 40), i))
		}
		ca := authorityOf(t, strings.Repeat("&", 60), strings.Repeat("<", 60))
		var all []*issued
		for i := range maxLineages {
			c := issueBy(t, ca, issuedAt.Add(time.Duration(i)*time.Hour), strings.Repeat("&", 60), append([]string{fmt.Sprintf("h%d.example.net", i)}, names...)...)
			dir := fmt.Sprintf("%s&%03d", strings.Repeat("d", 200), i)
			h.file(fmt.Sprintf("%s/local/%s/%s.crt", caddyStoreDir, dir, dir), string(c.pem))
			all = append(all, c)
		}
		pid := h.unit(strings.Repeat("s", 200)+".service", "/usr/bin/caddy")
		for range 70 {
			h.serveTLS(pid, all[:maxAsks]...)
		}
		batch, err := h.collect(scanTime)
		if err != nil {
			t.Fatal(err)
		}
		assertValidGraphBatch(t, batch)
		batch.Hash = strings.Repeat("0", 64)
		raw, _ := json.Marshal(batch)
		t.Logf("%d bytes, %d entities, %d facts, %d links", len(raw), len(batch.Entities), len(batch.Facts), len(batch.Edges))
		if len(raw) > 3<<19 || len(batch.Entities) != maxLineages || len(batch.Facts) != 2*maxLineages || len(batch.Edges) != maxLinks {
			t.Errorf("%d bytes, %d entities, %d facts, %d links", len(raw), len(batch.Entities), len(batch.Facts), len(batch.Edges))
		}
	})

	t.Run("more listeners than a pass asks", func(t *testing.T) {
		h := newCertHost(t)
		site := issue(t, issuedAt, "site.example.net")
		h.certbot("site.example.net", site)
		pid := h.unit("nginx.service", "/usr/sbin/nginx")
		for range 70 {
			h.serveTLS(pid, site)
		}
		if r := h.scan(scanTime)["certbot/site.example.net"]; len(r.links) != maxListeners || len(h.asks()) != maxListeners {
			t.Errorf("%d links, %d handshakes", len(r.links), len(h.asks()))
		}
	})

	t.Run("more names than an address is asked for", func(t *testing.T) {
		h := newCertHost(t)
		many := []string{"m0.example.org"}
		for i := 1; i < 12; i++ {
			many = append(many, fmt.Sprintf("m%d.example.org", i))
		}
		h.certbot("many.example.org", issue(t, issuedAt.Add(-time.Hour), many...))
		for i := range 20 {
			h.certbot(fmt.Sprintf("h%02d.example.net", i), issue(t, issuedAt.Add(time.Duration(i)*time.Hour), fmt.Sprintf("h%02d.example.net", i)))
		}
		caddy := h.serveTLS(h.unit("caddy.service", "/usr/bin/caddy"), issue(t, issuedAt, "default.invalid"))
		h.scan(scanTime)
		// One name of each lineage before a second name of any, the lineage
		// closest to its expiry first.
		want := "[m0.example.org h00.example.net h01.example.net h02.example.net h03.example.net h04.example.net h05.example.net h06.example.net]"
		var asked []string
		for _, a := range h.asks() {
			asked = append(asked, strings.TrimPrefix(a, "127.0.0.1:"+caddy.port+" "))
		}
		if n, peak := caddy.count(); n != maxAsks || peak != 1 || fmt.Sprint(asked) != want {
			t.Errorf("%d connections, %d at a time, for %v", n, peak, asked)
		}
	})

	t.Run("listeners that never answer", func(t *testing.T) {
		h := newCertHost(t)
		h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net", "www.example.net"))
		pid := h.unit("proxy.service", "/opt/proxy")
		var all []*endpoint
		for range 24 {
			all = append(all, h.serve(pid, silent))
		}
		h.certs.handshakeTimeout, h.certs.passBudget = 200*time.Millisecond, 500*time.Millisecond
		start := time.Now()
		h.scan(scanTime)
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("the pass took %s with a budget of 500ms", took)
		}
		count := func() (total int) {
			for _, e := range all {
				n, _ := e.count()
				if total += n; n > 1 {
					t.Errorf("a silent listener was asked %d times", n)
				}
			}
			return total
		}
		// Four at a time, 200 ms each, 500 ms in all: some were never reached.
		total := count()
		if total >= len(all) {
			t.Errorf("%d of %d listeners asked", total, len(all))
		}
		// No retry before the next round is due.
		h.scan(scanTime.Add(10 * time.Minute))
		h.scan(scanTime.Add(5 * time.Hour))
		if again := count(); again != total {
			t.Errorf("listeners were asked again: %d connections, then %d", total, again)
		}
	})
}

func TestAnUnchangedHostKeepsOneHashPerHandshakePass(t *testing.T) {
	h := newCertHost(t)
	site := issue(t, issuedAt, "site.example.net")
	h.certbot("site.example.net", site)
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"))
	h.acme("dns.example.org_ecc", issue(t, issuedAt, "dns.example.org"))
	pid := h.unit("nginx.service", "/usr/sbin/nginx")
	nginx := h.serveTLS(pid, site)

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
	checkTime := func(batchAt, passAt time.Time) {
		t.Helper()
		batch, err := h.collect(batchAt)
		if err != nil || len(batch.Edges) != 1 || batch.Edges[0].Rel != "secured_by" {
			t.Fatalf("handshake edges: %+v, %v", batch.Edges, err)
		}
		attrs := batch.Edges[0].Attrs
		within, err := strconv.Atoi(attrs["within_s"])
		end := h.certs.pass.at
		if err != nil || within < 1 || within > int(passBudget.Seconds()) || !end.After(passAt) || end.Sub(passAt) > time.Duration(within)*time.Second || attrs["at"] != end.UTC().Format(time.RFC3339) {
			t.Errorf("handshake time at %v: %+v", batchAt, attrs)
		}
	}
	checkTime(at, scanTime)
	next := at.Add(10 * time.Minute)
	if got := h.hash(next); got == want {
		t.Error("the next handshake must change the hash")
	} else {
		want = got
	}
	checkTime(next, next)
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
	h.certbot("site.example.net", site)
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), site)
	h.serve(h.unit("proxy.service", "/opt/proxy"), silent)
	h.certs.Wait = false
	h.certs.handshakeTimeout = 300 * time.Millisecond

	start := time.Now()
	got := h.scan(scanTime)
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Errorf("Collect took %s", took)
	}
	if r := got["certbot/site.example.net"]; len(r.links) != 0 || r.cert == nil {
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
	if r := got["certbot/site.example.net"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+nginx.port+" true]" {
		t.Errorf("after the round: %+v", r)
	}
	if c := h.certs.Cadence(); c != certCadence {
		t.Errorf("cadence %s afterwards", c)
	}
	if n, _ := nginx.count(); n != 1 {
		t.Errorf("%d connections for one name: more than one round", n)
	}
}

func TestARoundEndsWhenTheAgentStops(t *testing.T) {
	h := newCertHost(t)
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"))
	pid := h.unit("proxy.service", "/opt/proxy")
	for range 12 {
		h.serve(pid, silent)
	}
	lifetime, stop := context.WithCancel(context.Background())
	h.certs.Lifetime, h.certs.Wait = lifetime, false
	h.certs.handshakeTimeout, h.certs.passBudget = 30*time.Second, time.Minute
	h.scan(scanTime)
	time.Sleep(50 * time.Millisecond)
	stop()
	h.certs.Wait = true
	start := time.Now()
	h.scan(scanTime.Add(time.Minute))
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the round went on for %s after the agent stopped", took)
	}
	if n := len(h.asks()); n > handshakeWorkers {
		t.Errorf("%d handshakes: the round went on to other listeners after the agent stopped", n)
	}
}

func TestAScanNeedsLittleMemory(t *testing.T) {
	h := newCertHost(t)
	var all []*issued
	for i := range 20 {
		c := issue(t, issuedAt.Add(time.Duration(i)*time.Hour), fmt.Sprintf("h%02d.example.net", i))
		h.certbot(fmt.Sprintf("h%02d.example.net", i), c)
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
	got := lineageRows(t, batch)
	if len(got) != 20 || len(got["certbot/h00.example.net"].links) != 12 {
		t.Fatalf("%d lineages; %d links", len(got), len(got["certbot/h00.example.net"].links))
	}
	t.Logf("peak live heap grew by %d KiB, test servers included", grew>>10)
	if grew > 2<<20 {
		t.Errorf("a scan with 20 lineages and 12 TLS listeners held %d KiB", grew>>10)
	}
}
