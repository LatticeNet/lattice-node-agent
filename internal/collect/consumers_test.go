package collect

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLinksFromHandshakes(t *testing.T) {
	t.Run("served only for the third name", func(t *testing.T) {
		h := newCertHost(t)
		c := issue(t, issuedAt, "a.example.net", "b.example.net", "c.example.net")
		h.certbot("a.example.net", c)
		fallback := issue(t, issuedAt, "default.invalid")
		config := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName == "c.example.net" {
				return &c.tls, nil
			}
			return &fallback.tls, nil
		}}
		nginx := h.serve(h.unit("nginx.service", "/usr/sbin/nginx"), func(conn net.Conn) {
			if server := tls.Server(conn, config); server.Handshake() == nil {
				_, _ = io.Copy(io.Discard, server)
			}
		})
		if r := h.scan(scanTime)["certbot/a.example.net"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+nginx.port+" true]" {
			t.Errorf("links %v", r.links)
		}
	})
	t.Run("a wildcard served for a name under it", func(t *testing.T) {
		h := newCertHost(t)
		wild := issue(t, issuedAt, "*.example.net")
		h.acme("*.example.net_ecc", wild)
		nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), issue(t, issuedAt, "default.invalid"), wild)
		r := h.scan(scanTime)["acme.sh/*.example.net_ecc"]
		if fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+nginx.port+" true]" || !strings.HasPrefix(r.ID, "cert:node-1/lineage/acme.sh/_.example.net_ecc-") {
			t.Errorf("links %v for %s; asked %v", r.links, r.ID, h.asks())
		}
	})
	t.Run("served on IPv6 only, beside another on IPv4", func(t *testing.T) {
		h := newCertHost(t)
		c := issue(t, issuedAt, "site.example.net")
		h.certbot("site.example.net", c)
		pid := h.unit("nginx.service", "/usr/sbin/nginx")
		v4 := h.serveTLS(pid, issue(t, issuedAt, "default.invalid"))
		v6 := h.serveOn("[::1]:"+v4.port, presenting(c))
		h.ss += fmt.Sprintf("tcp LISTEN 0 511 [::]:%s [::]:* users:((\"p%d\",pid=%d,fd=4))\n", v6.port, pid, pid)
		if r := h.scan(scanTime)["certbot/site.example.net"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+v4.port+" true]" {
			t.Errorf("links %v", r.links)
		}
	})
	t.Run("a container", func(t *testing.T) {
		h := newCertHost(t)
		site := issue(t, issuedAt, "site.example.net")
		h.certbot("site.example.net", site)
		web := h.serveTLS(0, site)
		h.unit("docker.service", "/usr/bin/dockerd")
		h.docker = `[{"Id":"` + strings.Repeat("01", 32) + `","Names":["/web-1"],"State":"running","Status":"Up","Labels":{"com.docker.compose.project":"web","com.docker.compose.service":"proxy"},
 "Ports":[{"IP":"0.0.0.0","PrivatePort":443,"PublicPort":` + web.port + `,"Type":"tcp"},{"PrivatePort":9000,"Type":"tcp"}]}]`
		if r := h.scan(scanTime)["certbot/site.example.net"]; fmt.Sprint(r.links) != "[compose/web/proxy handshake "+web.port+" true]" {
			t.Errorf("links %v", r.links)
		}
		// Docker stops answering: the links of containers go, the lineage stays.
		h.dockerErr = os.ErrDeadlineExceeded
		if r, ok := h.scan(scanTime.Add(time.Minute))["certbot/site.example.net"]; !ok || r.cert == nil || len(r.links) != 0 {
			t.Errorf("without Docker's list: %+v", r)
		}
	})
}

// An answer at an address is credited to the one service that owns it.
func TestASharedAddressIsCreditedToItsOwnerOnly(t *testing.T) {
	h := newCertHost(t)
	site, api := issue(t, issuedAt, "site.example.net"), issue(t, issuedAt, "api.example.net")
	h.certbot("site.example.net", site)
	h.certbot("api.example.net", api)

	// Two units share one port, each with a socket of its own. Either may
	// have answered.
	shared := h.serveTLS(h.unit("blue.service", "/usr/sbin/nginx"), site)
	h.listens(h.unit("green.service", "/usr/sbin/nginx"), "tcp", "0.0.0.0:"+shared.port)
	// One unit holds a port on every address, another the same port on
	// loopback, which is where a local client ends up.
	local := h.serveTLS(0, api)
	h.listens(h.unit("public.service", "/opt/public"), "tcp", "0.0.0.0:"+local.port)
	h.listens(h.unit("local.service", "/opt/local"), "tcp", "127.0.0.1:"+local.port)

	got := h.scan(scanTime)
	if r := got["certbot/site.example.net"]; len(r.links) != 0 {
		t.Errorf("two owners, and the link went to %v", r.links)
	}
	if n, _ := shared.count(); n != 0 {
		t.Errorf("%d connections to an address nobody can be credited for", n)
	}
	if r := got["certbot/api.example.net"]; fmt.Sprint(r.links) != "[systemd/local.service handshake "+local.port+" true]" {
		t.Errorf("links %v", r.links)
	}
}

func TestSomeListenersAreNeverAsked(t *testing.T) {
	h := newCertHost(t)
	h.certbot("site.example.net", issue(t, issuedAt, "site.example.net"))
	untouched := map[string]*endpoint{
		// sshd logs what is not SSH, and SSH Guard reads that log.
		"sshd": h.serve(h.unit("ssh.service", "/usr/sbin/sshd"), silent),
	}
	// A connection to a socket systemd holds starts the service behind it.
	h.start(fakeProcess{pid: 1, exe: "/usr/lib/systemd/systemd", cgroup: "/init.scope"})
	untouched["a socket systemd holds"] = h.serve(1, silent)
	h.start(fakeProcess{pid: 500, exe: "/usr/lib/systemd/systemd", cgroup: "/user.slice/user-1000.slice/user@1000.service/init.scope", uid: 1000})
	untouched["a socket a user's systemd holds"] = h.serve(500, silent)
	// A pool of local exits.
	pool := h.unit("pool.service", "/usr/bin/sing-box")
	for port := 25000; port < 25020; port++ {
		h.listens(pool, "tcp", "127.0.0.1:"+strconv.Itoa(port))
	}
	untouched["a port of a pool"] = h.serve(0, silent)
	h.listens(pool, "tcp", "127.0.0.1:"+untouched["a port of a pool"].port)
	// Addresses the host does not have, or that cannot be dialled as printed.
	web := h.unit("web.service", "/opt/web")
	h.listens(web, "tcp", "192.0.2.10:443")
	h.listens(web, "tcp", "[fe80::1]:443")
	asked := h.serveTLS(web, issue(t, issuedAt, "default.invalid"))

	h.scan(scanTime)
	for name, e := range untouched {
		if n, _ := e.count(); n != 0 {
			t.Errorf("%s: %d connections", name, n)
		}
	}
	if fmt.Sprint(h.asks()) != "[127.0.0.1:"+asked.port+" site.example.net]" {
		t.Errorf("asked %v", h.asks())
	}
}

// What a listener presented is reported until the next pass ends, and a pass
// is due when the owner of an address changed.
func TestAnAnswerLastsOnePass(t *testing.T) {
	h := newCertHost(t)
	c := issue(t, issuedAt, "site.example.net")
	h.certbot("site.example.net", c)
	var other atomic.Bool
	pid := h.unit("nginx.service", "/usr/sbin/nginx")
	e := h.serve(pid, func(conn net.Conn) {
		if other.Load() {
			presenting(issue(t, issuedAt, "default.invalid"))(conn)
		} else {
			presenting(c)(conn)
		}
	})
	links := func(after time.Duration) string {
		t.Helper()
		return fmt.Sprint(h.scan(scanTime.Add(after))["certbot/site.example.net"].links)
	}
	link := "[systemd/nginx.service handshake " + e.port + " true]"
	if got := links(0); got != link {
		t.Fatal(got)
	}

	// A worker behind the same unit and process now presents something else.
	// Nothing on the host shows it, so the old answer stands for this pass
	// and not for the next.
	other.Store(true)
	if got := links(5 * time.Hour); got != link {
		t.Errorf("within the pass: %s", got)
	}
	if got := links(6 * time.Hour); got != "[]" {
		t.Errorf("after the next pass: %s", got)
	}

	// The unit is restarted with the certificate again: that shows, and is a
	// reason to ask before six hours are over.
	other.Store(false)
	if err := os.RemoveAll(filepath.Join(h.proc, strconv.Itoa(pid))); err != nil {
		t.Fatal(err)
	}
	h.start(fakeProcess{pid: 4000, exe: "/usr/sbin/nginx", cgroup: "/system.slice/nginx.service"})
	h.ss = ""
	h.listens(4000, "tcp", "0.0.0.0:"+e.port)
	if got := links(6*time.Hour + 20*time.Minute); got != link {
		t.Errorf("after the restart: %s", got)
	}

	// Another service takes the address. The answer nginx gave is not its,
	// even though it serves the same certificate.
	if err := os.RemoveAll(filepath.Join(h.proc, "4000")); err != nil {
		t.Fatal(err)
	}
	h.ss = ""
	h.listens(h.unit("app.service", "/opt/app"), "tcp", "0.0.0.0:"+e.port)
	if got := links(6*time.Hour + 21*time.Minute); got != "[]" {
		t.Errorf("another service at the address, before it was asked: %s", got)
	}
	if got := links(6*time.Hour + 40*time.Minute); got != "[systemd/app.service handshake "+e.port+" true]" {
		t.Errorf("another service at the address, after it was asked: %s", got)
	}
}

// A server that listens over QUIC alone cannot be asked, and what its
// configuration names is not taken for what it serves: a file there may be
// for an outbound, or for another instance of the program.
func TestAConfigurationIsNoLink(t *testing.T) {
	h := newCertHost(t)
	h.certbot("quic.example.net", issue(t, issuedAt, "quic.example.net"))
	h.listens(h.unit("hysteria-server.service", "/usr/local/bin/hysteria"), "udp", "*:443")
	h.file("/etc/hysteria/config.yaml", "listen: :443\ntls:\n  cert: /etc/letsencrypt/live/quic.example.net/fullchain.pem\n")
	h.listens(h.unit("sing-box.service", "/usr/bin/sing-box"), "udp", "*:8443")
	h.file("/etc/sing-box/config.json", `{"outbounds":[{"tls":{"certificate_path":"/etc/letsencrypt/live/quic.example.net/fullchain.pem"}}]}`)
	if r := h.scan(scanTime)["certbot/quic.example.net"]; r.cert == nil || len(r.links) != 0 {
		t.Errorf("%+v", r)
	}
	names, _ := h.openedNames()
	for _, name := range names {
		if !publicFileRe.MatchString(name) {
			t.Errorf("%s was opened", name)
		}
	}
}

// Two services can hold one address without that showing as two sockets of
// two programs: units of one program that share a port, or a socket one
// passed on to the other. What answers there is not credited to either.
func TestASocketOfTwoServicesIsNotAsked(t *testing.T) {
	site := issue(t, issuedAt, "site.example.net")
	for name, c := range map[string]struct {
		users []string // of each socket at the address; %d is blue, green, a process of blue, and one nobody knows
		link  bool
	}{
		"two units of one program share the port":       {[]string{`("nginx",pid=%[1]d,fd=6)`, `("nginx",pid=%[2]d,fd=6)`}, false},
		"one socket that two units hold":                {[]string{`("nginx",pid=%[1]d,fd=6),("nginx",pid=%[2]d,fd=6)`}, false},
		"a process nobody knows holds the socket too":   {[]string{`("nginx",pid=%[1]d,fd=6),("nginx",pid=%[4]d,fd=6)`}, false},
		"a process nobody knows shares the port":        {[]string{`("nginx",pid=%[1]d,fd=6)`, `("nginx",pid=%[4]d,fd=6)`}, false},
		"the workers of one unit share the port":        {[]string{`("nginx",pid=%[1]d,fd=6)`, `("nginx",pid=%[3]d,fd=6),("nginx",pid=%[1]d,fd=6)`}, true},
		"systemd keeps the socket it started a unit on": {[]string{`("systemd",pid=1,fd=40),("nginx",pid=%[1]d,fd=3)`}, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newCertHost(t)
			h.certbot("site.example.net", site)
			h.start(fakeProcess{pid: 1, exe: "/usr/lib/systemd/systemd", cgroup: "/init.scope"})
			blue, green, worker := h.unit("blue.service", "/usr/sbin/nginx"), h.unit("green.service", "/usr/sbin/nginx"), h.unit("blue.service", "/usr/sbin/nginx")
			at := h.serveTLS(0, site)
			for _, users := range c.users {
				h.ss += "tcp LISTEN 0 511 0.0.0.0:" + at.port + " 0.0.0.0:* users:(" + fmt.Sprintf(users, blue, green, worker, 99999) + ")\n"
			}
			r := h.scan(scanTime)["certbot/site.example.net"]
			if want := "[systemd/blue.service handshake " + at.port + " true]"; c.link && fmt.Sprint(r.links) != want {
				t.Errorf("links %v, want %s", r.links, want)
			}
			if n, _ := at.count(); !c.link && (n != 0 || len(r.links) != 0) {
				t.Errorf("%d connections, links %v", n, r.links)
			}
		})
	}
}

func TestTargets(t *testing.T) {
	h := newCertHost(t)
	site, outside := issue(t, issuedAt, "site.example.net"), issue(t, issuedAt, "notes.example.com")
	h.certbot("site.example.net", site)
	// nginx serves the lineage under a name that is not on the certificate,
	// which only the operator knows to ask for.
	fallback := issue(t, issuedAt, "default.invalid")
	config := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName == "alias.example.net" {
			return &site.tls, nil
		}
		return &fallback.tls, nil
	}}
	web := h.serve(h.unit("nginx.service", "/usr/sbin/nginx"), func(conn net.Conn) {
		if server := tls.Server(conn, config); server.Handshake() == nil {
			_, _ = io.Copy(io.Discard, server)
		}
	})
	a, b := h.serveTLS(0, outside), h.serveTLS(0, issue(t, issuedAt, "notes.example.com"))
	gone := h.serve(0, silent)
	targets := "127.0.0.1:" + a.port + "@notes.example.com, 127.0.0.1:" + b.port + "@notes.example.com,127.0.0.1:" + gone.port + ",127.0.0.1:" + web.port + "@alias.example.net"
	for i := range 12 {
		targets += fmt.Sprintf(",127.0.0.1:%s@t%02d.example.net", web.port, i)
	}
	h.certs.Targets = ParseCertTargets(targets)

	got := h.scan(scanTime)
	one, other := got["target/notes.example.com"], got["target/notes.example.com#2"]
	if one.cert == nil || other.cert == nil || one.ID == other.ID || one.cert.SHA256 == other.cert.SHA256 || one.renewal != (certRenewal{Manager: "target"}) {
		t.Errorf("two targets with one name: %+v and %+v", one, other)
	}
	for key, r := range got {
		if strings.HasPrefix(key, "target/endpoint-") && r.cert != nil {
			t.Errorf("a target that does not answer: %+v", r)
		}
	}
	// The target that presents a lineage of this host is that lineage, and
	// the service at its address is seen to use it.
	if _, listed := got["target/alias.example.net"]; listed {
		t.Error("a target that presents a lineage of this host was listed as another certificate")
	}
	if r := got["certbot/site.example.net"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+web.port+" true]" {
		t.Errorf("links %v", r.links)
	}
	// Thirteen targets and a lineage at one address, and eight handshakes.
	if n, peak := web.count(); n != maxAsks || peak != 1 {
		t.Errorf("%d connections to one address in one pass, %d at a time", n, peak)
	}
}

// An IPv4 address written as an IPv6 one is the same address, with the same
// allowance, in a target and in what ss prints for a socket.
func TestAnAddressWrittenTwoWaysIsAskedOnce(t *testing.T) {
	h := newCertHost(t)
	h.certbot("site.example.net", issue(t, issuedAt, "site.example.net"))
	web := h.serveTLS(0, issue(t, issuedAt, "default.invalid"))
	pid := h.unit("nginx.service", "/usr/sbin/nginx")
	h.ss += fmt.Sprintf("tcp LISTEN 0 511 [::ffff:127.0.0.1]:%s *:* users:((\"nginx\",pid=%d,fd=6))\n", web.port, pid)
	var targets []string
	for i := range 6 {
		targets = append(targets, fmt.Sprintf("127.0.0.1:%s@a%d.example.net,[::ffff:127.0.0.1]:%s@b%d.example.net", web.port, i, web.port, i))
	}
	h.certs.Targets = ParseCertTargets(strings.Join(targets, ","))
	h.scan(scanTime)
	if n, peak := web.count(); n != maxAsks || peak != 1 {
		t.Errorf("%d connections to one address in one pass, %d at a time; asked %v", n, peak, h.asks())
	}
}
