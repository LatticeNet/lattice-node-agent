package collect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// quietHost keeps one lineage nobody serves, on a host where every service
// answers: nginx with another certificate, and a plain HTTP application.
func quietHost(t *testing.T) *certHost {
	h := newCertHost(t)
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
	h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), issue(t, issuedAt, "other.example.net"))
	h.serve(h.unit("app.service", "/opt/app"), plain)
	h.certs.handshakeTimeout = 150 * time.Millisecond
	return h
}

func container(id byte, name, state, ports string) string {
	return fmt.Sprintf(`{"Id":"%s","Names":["/%s"],"State":"%s","Status":"x","Ports":[%s]}`, strings.Repeat(fmt.Sprintf("%02x", id), 32), name, state, ports)
}

// docker starts the daemon and, for each container, one process of it.
func (h *certHost) dockerRuns(containers ...string) {
	h.unitFrom("/usr/lib/systemd/system/docker.service", "docker.service", "/usr/bin/dockerd")
	h.docker = "[" + strings.Join(containers, ",") + "]"
	for i := range containers {
		h.pid++
		h.start(fakeProcess{pid: h.pid, exe: "/app/server", cgroup: "/system.slice/docker-" + strings.Repeat(fmt.Sprintf("%02x", i+1), 32) + ".scope"})
	}
}

// A certificate reads as served by nobody only when every service of the host
// is accounted for. Each case adds one thing to a host where that holds.
func TestCheckedNeedsEveryServiceAccountedFor(t *testing.T) {
	const packaged = "/usr/lib/systemd/system/"
	for name, c := range map[string]struct {
		want  string
		setup func(h *certHost) *endpoint // the endpoint, if any, must not be connected to
	}{
		"everything answers": {"", func(h *certHost) *endpoint { return nil }},
		"a listener stays silent": {"no_answer", func(h *certHost) *endpoint {
			h.serve(h.unit("proxy.service", "/opt/proxy"), silent)
			return nil
		}},
		// A configuration is read to find links, never to show that there are none.
		"silent, and its configuration names another certificate": {"no_answer", func(h *certHost) *endpoint {
			h.serve(h.unit("sing-box.service", "/usr/bin/sing-box"), silent)
			other := issue(t, issuedAt, "proxy.example.net")
			h.file("/etc/tls/proxy.crt", string(other.pem))
			h.file("/etc/sing-box/config.json", `{"inbounds":[{"type":"trojan","tls":{"certificate_path":"/etc/tls/proxy.crt","key_path":"/etc/tls/proxy.key"}}]}`)
			return nil
		}},
		"a listener refuses the name": {"tls_refused", func(h *certHost) *endpoint {
			h.serve(h.unit("strict.service", "/opt/strict"), refusing)
			return nil
		}},
		"a listener hangs up": {"tls_refused", func(h *certHost) *endpoint {
			h.serve(h.unit("shy.service", "/opt/shy"), func(conn net.Conn) { _, _ = conn.Read(make([]byte, 16)) })
			return nil
		}},
		"a unit without a listener": {"unknown_service", func(h *certHost) *endpoint {
			h.unit("tunnel.service", "/usr/local/bin/frpc")
			return nil
		}},
		"a monitoring agent without a listener": {"", func(h *certHost) *endpoint {
			h.unit("node_exporter.service", "/usr/local/bin/node_exporter")
			return nil
		}},
		"a program that only calls itself a monitoring agent": {"unknown_service", func(h *certHost) *endpoint {
			h.pid++
			h.start(fakeProcess{pid: h.pid, comm: "node_exporter", cgroup: "/system.slice/exporter.service"})
			h.list += "exporter.service loaded active running x\n"
			h.show += shown("exporter.service", "active", "running", "/etc/systemd/system/exporter.service")
			return nil
		}},
		"enabled and stopped": {"stopped", func(h *certHost) *endpoint {
			h.down("gitea.service", "enabled", "simple")
			return nil
		}},
		"disabled and stopped": {"", func(h *certHost) *endpoint {
			h.down("gitea.service", "disabled", "simple")
			return nil
		}},
		"a job that ran and is done": {"", func(h *certHost) *endpoint {
			h.down("firstboot.service", "enabled", "oneshot")
			return nil
		}},
		"plumbing with a UDP socket": {"", func(h *certHost) *endpoint {
			h.listens(h.unitFrom(packaged+"systemd-timesyncd.service", "systemd-timesyncd.service", "/usr/lib/systemd/systemd-timesyncd"), "udp", "*:123")
			h.unitFrom(packaged+"cron.service", "cron.service", "/usr/sbin/cron")
			return nil
		}},
		"a unit by hand under a plumbing name": {"udp_listener", func(h *certHost) *endpoint {
			h.listens(h.unit("systemd-timesyncd.service", "/opt/quic-server"), "udp", "*:123")
			return nil
		}},
		"the journal served over HTTPS": {"unknown_service", func(h *certHost) *endpoint {
			h.unitFrom(packaged+"systemd-journal-upload.service", "systemd-journal-upload.service", "/usr/lib/systemd/systemd-journal-upload")
			return nil
		}},
		"plumbing with a TCP listener is asked": {"no_answer", func(h *certHost) *endpoint {
			h.serve(h.unitFrom(packaged+"dbus.service", "dbus.service", "/usr/bin/dbus-daemon"), silent)
			return nil
		}},
		"a UDP listener beside one that answers": {"udp_listener", func(h *certHost) *endpoint {
			pid := h.unit("caddy.service", "/usr/bin/caddy")
			h.serveTLS(pid, issue(t, issuedAt, "other.example.net"))
			h.listens(pid, "udp", "*:443")
			return nil
		}},
		"QUIC only": {"udp_listener", func(h *certHost) *endpoint {
			h.listens(h.unit("caddy.service", "/usr/bin/caddy"), "udp", "*:443")
			return nil
		}},
		"a UDP port in the range of outgoing ones, seen for the first time": {"udp_listener", func(h *certHost) *endpoint {
			pid := h.unit("web.service", "/opt/web")
			h.serveTLS(pid, issue(t, issuedAt, "other.example.net"))
			h.listens(pid, "udp", "*:55000")
			return nil
		}},
		"DNS over UDP": {"", func(h *certHost) *endpoint {
			pid := h.unit("dnsproxy.service", "/usr/local/bin/dnsproxy")
			h.serveTLS(pid, issue(t, issuedAt, "other.example.net"))
			h.listens(pid, "udp", "*:53")
			return nil
		}},
		"a container that publishes its port and answers": {"", func(h *certHost) *endpoint {
			web := h.serveTLS(0, issue(t, issuedAt, "other.example.net"))
			h.dockerRuns(container(1, "web", "running", `{"IP":"0.0.0.0","PrivatePort":443,"PublicPort":`+web.port+`,"Type":"tcp"}`),
				container(2, "old", "exited", `{"PrivatePort":443,"Type":"tcp"}`))
			return nil
		}},
		"a container with a port it does not publish": {"private_port", func(h *certHost) *endpoint {
			h.dockerRuns(container(1, "web", "running", `{"PrivatePort":443,"Type":"tcp"}`))
			return nil
		}},
		"a container that publishes a UDP port": {"udp_listener", func(h *certHost) *endpoint {
			web := h.serveTLS(0, issue(t, issuedAt, "other.example.net"))
			h.dockerRuns(container(1, "web", "running", `{"IP":"0.0.0.0","PrivatePort":443,"PublicPort":`+web.port+`,"Type":"tcp"},{"IP":"0.0.0.0","PrivatePort":443,"PublicPort":443,"Type":"udp"}`))
			return nil
		}},
		"a container without ports": {"unknown_service", func(h *certHost) *endpoint {
			h.dockerRuns(container(1, "worker", "running", ""))
			return nil
		}},
		"a container that was created and not started": {"stopped", func(h *certHost) *endpoint {
			h.dockerRuns(container(1, "web", "created", ""))
			return nil
		}},
		"a container Docker does not list": {"unknown_service", func(h *certHost) *endpoint {
			h.pid++
			h.start(fakeProcess{pid: h.pid, exe: "/app/web", cgroup: "/machine.slice/libpod-" + strings.Repeat("cd", 32) + ".scope"})
			h.serveTLS(h.pid, issue(t, issuedAt, "other.example.net"))
			return nil
		}},
		"Docker does not answer": {"containers_unknown", func(h *certHost) *endpoint {
			h.dockerRuns()
			h.dockerErr = errors.New("timeout")
			return nil
		}},
		"systemd does not answer": {"units_unknown", func(h *certHost) *endpoint {
			h.fail["show"] = errors.New("Failed to connect to bus")
			return nil
		}},
		"somebody is logged in": {"", func(h *certHost) *endpoint {
			h.start(fakeProcess{pid: 900, exe: "/usr/bin/bash", cgroup: "/user.slice/user-0.slice/session-3.scope"})
			h.start(fakeProcess{pid: 901, exe: "/usr/sbin/sshd", cgroup: "/user.slice/user-0.slice/session-3.scope"})
			return nil
		}},
		"a tunnel started from a shell": {"unknown_service", func(h *certHost) *endpoint {
			h.start(fakeProcess{pid: 900, exe: "/usr/local/bin/frpc", cgroup: "/user.slice/user-0.slice/session-3.scope"})
			return nil
		}},
		"a server started from a shell is asked": {"no_answer", func(h *certHost) *endpoint {
			h.start(fakeProcess{pid: 900, exe: "/usr/bin/bash", cgroup: "/user.slice/user-0.slice/session-3.scope"})
			h.serve(900, silent)
			return nil
		}},
		"a socket systemd holds for a service that is not running": {"socket_activated", func(h *certHost) *endpoint {
			h.start(fakeProcess{pid: 1, exe: "/usr/lib/systemd/systemd", cgroup: "/init.scope"})
			return h.serve(1, silent)
		}},
		"a socket a user's systemd holds": {"socket_activated", func(h *certHost) *endpoint {
			h.start(fakeProcess{pid: 500, exe: "/usr/lib/systemd/systemd", cgroup: "/user.slice/user-1000.slice/user@1000.service/init.scope", uid: 1000})
			h.list += "user@1000.service loaded active running x\n"
			h.show += shown("user@1000.service", "active", "running", packaged+"user@.service")
			return h.serve(500, silent)
		}},
		"sshd": {"", func(h *certHost) *endpoint {
			return h.serve(h.unitFrom(packaged+"ssh.service", "ssh.service", "/usr/sbin/sshd"), silent)
		}},
		"a program that only calls itself sshd": {"unknown_service", func(h *certHost) *endpoint {
			h.start(fakeProcess{pid: 900, comm: "sshd", cgroup: "/system.slice/backdoor.service"})
			h.list += "backdoor.service loaded active running x\n"
			h.show += shown("backdoor.service", "active", "running", "/etc/systemd/system/backdoor.service")
			return h.serve(900, silent)
		}},
		"a pool of local ports": {"pool", func(h *certHost) *endpoint {
			pool := h.unit("pool.service", "/usr/bin/sing-box")
			for port := 25000; port < 25020; port++ {
				h.listens(pool, "tcp", "127.0.0.1:"+strconv.Itoa(port))
			}
			e := h.serve(0, silent)
			h.listens(pool, "tcp", "127.0.0.1:"+e.port)
			return e
		}},
		"a listener on an address the host does not have": {"not_local", func(h *certHost) *endpoint {
			pid := h.unit("web.service", "/opt/web")
			h.listens(pid, "tcp", "192.0.2.10:443")
			h.listens(pid, "tcp", "[fe80::1]:443")
			return nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := quietHost(t)
			untouched := c.setup(h)
			got := h.scan(scanTime)["certbot/moved.example.net"]
			if got.is() != c.want || len(got.links) != 0 {
				t.Errorf("got %q with links %v, want %q\n%s", got.is(), got.links, c.want, h.explain.String())
			}
			if said := strings.Contains(h.explain.String(), "("+c.want+")") || strings.Contains(h.explain.String(), "could not be read"); said != (c.want != "") {
				t.Errorf("told the operator: %q", h.explain.String())
			}
			if untouched != nil {
				if n, _ := untouched.count(); n != 0 {
					t.Errorf("%d connections to a listener that must not be asked", n)
				}
			}
			for _, a := range h.asks() {
				if !strings.HasPrefix(a, "127.0.0.1:") {
					t.Errorf("asked %s", a)
				}
			}
		})
	}
}

// A proxy opens a UDP socket per upstream and closes it again. The answer
// must not change with every scan that happens to see one.
func TestAUDPSocketSeenOnceCountsForSixHours(t *testing.T) {
	h := quietHost(t)
	pid := h.unit("proxy.service", "/opt/proxy")
	h.serveTLS(pid, issue(t, issuedAt, "other.example.net"))
	before := h.ss
	h.listens(pid, "udp", "*:41000")
	if got := h.scan(scanTime)["certbot/moved.example.net"]; got.is() != "udp_listener" {
		t.Fatalf("%q", got.is())
	}
	h.ss = before
	if got := h.scan(scanTime.Add(5 * time.Hour))["certbot/moved.example.net"]; got.is() != "udp_listener" {
		t.Errorf("five hours after the socket was seen: %q", got.is())
	}
	if got := h.scan(scanTime.Add(12 * time.Hour))["certbot/moved.example.net"]; got.is() != "" {
		t.Errorf("twelve hours after: %q", got.is())
	}
}

// A link settles what a service does with a lineage, whatever else is unknown
// about it; and a configuration is where links to servers come from that
// cannot be asked.
func TestLinksFromConfigurations(t *testing.T) {
	h := newCertHost(t)
	old := issue(t, issuedAt.Add(-60*24*time.Hour), "*.example.net", "example.net")
	wild := issue(t, issuedAt, "*.example.net", "example.net")
	site := issue(t, issuedAt, "site.example.org")
	h.acme("*.example.net_ecc", wild, "dns_cf")
	h.certbot("site.example.org", site, "standalone")
	h.certbot("other.example.org", issue(t, issuedAt, "other.example.org"), "standalone")

	// hysteria listens on QUIC only, reads a copy, and was started with a
	// file beside the default one.
	h.listens(h.unit("hysteria-server@blue.service", "/usr/local/bin/hysteria"), "udp", "*:443")
	h.file("/etc/hysteria/config.yaml", "listen: :443\ntls:\n  cert: /etc/hysteria/none.crt\n")
	h.file("/etc/hysteria/blue.yaml", "listen: :443\ntls:\n  cert: /etc/hysteria/server.crt\n  key: /etc/hysteria/server.key\nauth:\n  password: "+secretMarker+"\n")
	h.file("/etc/hysteria/server.crt", string(wild.pem))
	h.file("/etc/hysteria/server.key", string(wild.key))
	// xray was given a copy before the last renewal.
	h.listens(h.unit("xray.service", "/usr/local/bin/xray"), "udp", "*:8443")
	h.file("/usr/local/etc/xray/config.json", `{"inbounds":[{"streamSettings":{"tlsSettings":{"certificates":[{"certificateFile": "/usr/local/etc/xray/cert.pem","keyFile":"/usr/local/etc/xray/cert.key"}]}}}]}`)
	h.file("/usr/local/etc/xray/cert.pem", string(old.pem))
	h.file("/usr/local/etc/xray/cert.key", string(old.key))
	// nginx is enabled and down; its configuration still names a certificate,
	// in the second of two files it includes on one line.
	h.down("nginx.service", "enabled", "forking")
	h.file("/etc/nginx/nginx.conf", "# ssl_certificate /etc/nginx/commented-out.pem;\nhttp { include mime.types; include vhosts/*.conf; include first.conf; include /etc/nginx/nginx.conf; }\n")
	h.file("/etc/nginx/mime.types", "types { text/html html; }\n")
	h.file("/etc/nginx/first.conf", "server { listen 80; }\n")
	h.file("/etc/nginx/vhosts/site.conf", "server { listen 443 ssl; ssl_certificate ssl/site.crt; ssl_certificate_key ssl/site.pem; }\n")
	h.file("/etc/nginx/ssl/site.crt", string(site.pem))
	h.file("/etc/nginx/ssl/site.pem", string(site.key)) // a key under a name that does not say so

	got := h.scan(scanTime)
	row := got["acme.sh/*.example.net_ecc"]
	if want := []string{"systemd/hysteria-server@blue.service config", "systemd/xray.service config  false"}; fmt.Sprint(row.links) != fmt.Sprint(want) || row.is() != "stopped" {
		t.Errorf("got %q and %q, want %q", row.links, row.is(), want)
	}
	if !strings.HasPrefix(row.ID, "cert:node-1/lineage/acme.sh/_.example.net_ecc-") || fmt.Sprint(row.cert.DNSNames) != "[*.example.net example.net]" {
		t.Errorf("a wildcard keeps its name and gets an id the server accepts: %s %v", row.ID, row.cert.DNSNames)
	}
	// nginx is settled for the certificate it names. hysteria and xray are
	// not, for a certificate they do not name: nobody can ask them.
	if r := got["certbot/site.example.org"]; fmt.Sprint(r.links) != "[systemd/nginx.service config]" || r.is() != "udp_listener" {
		t.Errorf("named by a stopped nginx: %v, %q", r.links, r.is())
	}
	if r := got["certbot/other.example.org"]; len(r.links) != 0 || r.is() != "stopped" {
		t.Errorf("the lineage nobody names: %v, %q", r.links, r.is())
	}
	if keys := h.keysOpened(); len(keys) != 0 {
		t.Errorf("private keys were opened: %v", keys)
	}
	for _, path := range h.opened {
		if strings.Contains(filepath.Base(path), "commented-out") {
			t.Errorf("%s was opened", path)
		}
	}

	// A long file is read through a window; a directive may sit on its edge.
	for _, pad := range []int{configWindow - 60, configWindow - 30, configWindow - 1, 3 * configWindow} {
		h.file("/etc/nginx/vhosts/site.conf", strings.Repeat("#", pad)+"\nserver { listen 443 ssl; ssl_certificate ssl/site.crt; }\n"+strings.Repeat(" ", configWindow))
		if r := h.scan(scanTime)["certbot/site.example.org"]; len(r.links) != 1 {
			t.Errorf("with %d bytes before the directive: %+v", pad, r.links)
		}
	}
}

func TestLinksFromHandshakes(t *testing.T) {
	t.Run("served only for the third name", func(t *testing.T) {
		h := newCertHost(t)
		c := issue(t, issuedAt, "a.example.net", "b.example.net", "c.example.net")
		h.certbot("a.example.net", c, "nginx")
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
			t.Errorf("links %v, %q", r.links, r.is())
		}
	})
	t.Run("a wildcard served for a name under it", func(t *testing.T) {
		h := newCertHost(t)
		wild := issue(t, issuedAt, "*.example.net")
		h.acme("*.example.net_ecc", wild, "dns_cf")
		nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), issue(t, issuedAt, "default.invalid"), wild)
		if r := h.scan(scanTime)["acme.sh/*.example.net_ecc"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+nginx.port+" true]" || r.is() != "wildcard" {
			t.Errorf("links %v, %q; asked %v", r.links, r.is(), h.asks())
		}
	})
	t.Run("another certificate with one of the names may be a copy", func(t *testing.T) {
		h := newCertHost(t)
		h.certbot("a.example.net", issue(t, issuedAt, "a.example.net", "b.example.net"), "nginx")
		// Issued later and for fewer names: nothing says where it came from.
		nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), issue(t, scanTime, "b.example.net"))
		if r := h.scan(scanTime)["certbot/a.example.net"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+nginx.port+" false]" {
			t.Errorf("links %v, %q", r.links, r.is())
		}
	})
	t.Run("served on IPv6 only, beside another on IPv4", func(t *testing.T) {
		h := newCertHost(t)
		c := issue(t, issuedAt, "site.example.net")
		h.certbot("site.example.net", c, "nginx")
		pid := h.unit("nginx.service", "/usr/sbin/nginx")
		v4 := h.serveTLS(pid, issue(t, issuedAt, "default.invalid"))
		v6 := h.serveOn("[::1]:"+v4.port, presenting(c))
		h.ss += fmt.Sprintf("tcp LISTEN 0 511 [::]:%s [::]:* users:((\"p%d\",pid=%d,fd=4))\n", v6.port, pid, pid)
		if r := h.scan(scanTime)["certbot/site.example.net"]; fmt.Sprint(r.links) != "[systemd/nginx.service handshake "+v4.port+" true]" {
			t.Errorf("links %v, %q", r.links, r.is())
		}
	})
	t.Run("one socket for both families is asked on both", func(t *testing.T) {
		h := quietHost(t)
		pid := h.unit("web.service", "/opt/web")
		v4 := h.serveOn("127.0.0.1:0", presenting(issue(t, issuedAt, "default.invalid")))
		v6 := h.serveOn("[::1]:"+v4.port, presenting(issue(t, issuedAt, "default.invalid")))
		h.listens(pid, "tcp", "*:"+v4.port)
		got := h.scan(scanTime)["certbot/moved.example.net"]
		a, _ := v4.count()
		b, _ := v6.count()
		if got.is() != "" || a != 1 || b != 1 {
			t.Errorf("%q, %d and %d connections", got.is(), a, b)
		}
	})
	t.Run("a container", func(t *testing.T) {
		h := newCertHost(t)
		site := issue(t, issuedAt, "site.example.net")
		h.certbot("site.example.net", site, "nginx")
		web := h.serveTLS(0, site)
		h.dockerRuns(`{"Id":"` + strings.Repeat("01", 32) + `","Names":["/web-1"],"State":"running","Status":"Up","Labels":{"com.docker.compose.project":"web","com.docker.compose.service":"proxy"},
 "Ports":[{"IP":"0.0.0.0","PrivatePort":443,"PublicPort":` + web.port + `,"Type":"tcp"},{"IP":"::","PrivatePort":443,"PublicPort":` + web.port + `,"Type":"tcp"}]}`)
		// Published on IPv6 too, where nothing answers in this test: the link stands.
		if r := h.scan(scanTime)["certbot/site.example.net"]; fmt.Sprint(r.links) != "[compose/web/proxy handshake "+web.port+" true]" {
			t.Errorf("links %v, %q", r.links, r.is())
		}
	})
}

// An answer belongs to the run of the service that gave it.
func TestAnAnswerDoesNotOutliveTheServiceThatGaveIt(t *testing.T) {
	h := newCertHost(t)
	c := issue(t, issuedAt, "site.example.net")
	h.certbot("site.example.net", c, "nginx")
	var encrypted atomic.Bool
	old := h.unit("app.service", "/opt/app")
	e := h.serve(old, func(conn net.Conn) {
		if encrypted.Load() {
			presenting(c)(conn)
		} else {
			plain(conn)
		}
	})
	lineage := func(after time.Duration) lineageRow {
		t.Helper()
		return h.scan(scanTime.Add(after))["certbot/site.example.net"]
	}
	if r := lineage(0); len(r.links) != 0 || r.is() != "" {
		t.Fatalf("%v, %q", r.links, r.is())
	}

	// The plain service goes; nginx takes the port and serves the certificate.
	if err := os.RemoveAll(filepath.Join(h.proc, strconv.Itoa(old))); err != nil {
		t.Fatal(err)
	}
	encrypted.Store(true)
	h.ss, h.list, h.show = "", "", ""
	h.unit("lattice-agent.service", "/usr/local/bin/lattice-agent")
	pid := h.unit("nginx.service", "/usr/sbin/nginx")
	h.listens(pid, "tcp", "0.0.0.0:"+e.port)
	// One minute later is too soon for another round, and the answer of the
	// service that left is not used in the meantime.
	if r := lineage(time.Minute); len(r.links) != 0 || r.is() != "pending" {
		t.Errorf("before nginx was asked: %v, %q", r.links, r.is())
	}
	link := "[systemd/nginx.service handshake " + e.port + " true]"
	if r := lineage(11 * time.Minute); fmt.Sprint(r.links) != link {
		t.Errorf("after nginx was asked: %v, %q", r.links, r.is())
	}

	// nginx is restarted and comes back without the certificate.
	encrypted.Store(false)
	if err := os.RemoveAll(filepath.Join(h.proc, strconv.Itoa(pid))); err != nil {
		t.Fatal(err)
	}
	h.start(fakeProcess{pid: pid, exe: "/usr/sbin/nginx", cgroup: "/system.slice/nginx.service", start: 777777})
	if r := lineage(12 * time.Minute); len(r.links) != 0 || r.is() != "pending" {
		t.Errorf("after the restart, before it was asked: %v, %q", r.links, r.is())
	}
	if r := lineage(25 * time.Minute); len(r.links) != 0 || r.is() != "" {
		t.Errorf("after the restart: %v, %q", r.links, r.is())
	}
}

func TestOnlyListenersOfThisHostAreAskedAndGently(t *testing.T) {
	h := newCertHost(t)
	site := issue(t, issuedAt, "site.example.net", "www.example.net")
	h.certbot("site.example.net", site, "nginx")
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
	nginxPID := h.unit("nginx.service", "/usr/sbin/nginx")
	nginx := h.serveTLS(nginxPID, site)
	h.listens(h.unit("nginx-blue.service", "/usr/sbin/nginx"), "tcp", "0.0.0.0:"+nginx.port) // a second unit shares the port

	got := h.scan(scanTime)
	if r := got["certbot/moved.example.net"]; r.is() != "" || len(r.links) != 0 {
		t.Errorf("%q, %v\n%s", r.is(), r.links, h.explain.String())
	}
	if r := got["certbot/site.example.net"]; len(r.links) != 2 {
		t.Errorf("both units behind the port serve it: %v", r.links)
	}
	if n, peak := nginx.count(); n != 3 || peak != 1 {
		t.Errorf("one address behind two units, three names: %d connections, %d at a time", n, peak)
	}

	// A listener bound to an address of the host is asked there.
	h.listens(nginxPID, "tcp", "192.0.2.10:443")
	h.certs.interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	var asked []string
	h.certs.handshake = func(_ context.Context, address, _ string) (*x509.Certificate, error) {
		h.mu.Lock()
		asked = append(asked, address) // the test itself must not dial it either
		h.mu.Unlock()
		return nil, &net.OpError{Op: "dial", Err: errors.New("no route to host")}
	}
	got = h.scan(scanTime.Add(20 * time.Minute))
	if !slices.Contains(asked, "192.0.2.10:443") {
		t.Errorf("not asked: %v", asked)
	}
	// A connection that could not be made is not an answer, and is not tried
	// again with the next name.
	if r := got["certbot/moved.example.net"]; r.is() != "no_answer" || len(asked) != 2 {
		t.Errorf("%q, asked %v", r.is(), asked)
	}
}

func TestLimits(t *testing.T) {
	t.Run("more lineages than a batch lists", func(t *testing.T) {
		h := newCertHost(t)
		for i := range 520 {
			c := issue(t, issuedAt.Add(time.Duration(i)*time.Hour), fmt.Sprintf("h%d.example.net", i))
			h.file(fmt.Sprintf("%s/local/h%d.example.net/h%d.example.net.crt", caddyStoreDir, i, i), string(c.pem))
		}
		h.certs.Targets = ParseCertTargets("127.0.0.1:1@a.example.net,127.0.0.1:2@b.example.net")
		h.serveTLS(h.unit("caddy.service", "/usr/bin/caddy"), issue(t, issuedAt, "default.invalid"))
		got := h.scan(scanTime)
		if len(got) != maxLineages { // the number at which the server reads a list as cut
			t.Fatalf("got %d lineages", len(got))
		}
		for i := range 30 {
			if _, ok := got[fmt.Sprintf("caddy/h%d.example.net", i)]; !ok {
				t.Errorf("lineage %d expires first and was cut", i)
			}
		}
		if first, last := got["caddy/h0.example.net"], got["caddy/h400.example.net"]; first.is() != "" || last.is() != "limit" {
			t.Errorf("the first to expire %q, and one whose name no listener was asked for %q", first.is(), last.is())
		}
	})

	// The worst case the caps allow: every field at its longest, in characters
	// that JSON writes six times as long, and a link for every lineage.
	t.Run("more bytes than a batch may have", func(t *testing.T) {
		long := strings.Repeat("n", 40)
		var names []string
		for i := range 90 {
			names = append(names, fmt.Sprintf("%s-%02d.example.net", long, i))
		}
		var rows []certRow
		for i := range maxLineages {
			leaf := issueLeaf(t, issuedAt.Add(time.Duration(i)*time.Hour), strings.Repeat("&", 300), names...)
			leaf.IssuerCN = strings.Repeat("<", 256)
			no := false
			rows = append(rows, certRow{
				lineage:   lineage{manager: "acme.sh", name: fmt.Sprintf("%s&%03d", strings.Repeat("d", 250), i), leaf: leaf, renewal: certRenewal{Manager: "acme.sh", Authenticator: strings.Repeat("a", 32), Scheduled: &no}},
				name:      strings.Repeat("&", 250),
				consumers: certConsumers{Checked: true},
				served:    []consumer{{service: serviceID("node-1", "systemd", strings.Repeat("s", 250)+strconv.Itoa(i)), port: 65535, current: &no}},
			})
		}
		batch, err := encodeCerts("node-1", scanTime, rows)
		if err != nil {
			t.Fatal(err)
		}
		assertValidGraphBatch(t, batch)
		batch.Hash = strings.Repeat("0", 64)
		raw, _ := json.Marshal(batch)
		t.Logf("%d bytes, %d entities, %d facts, %d links", len(raw), len(batch.Entities), len(batch.Facts), len(batch.Edges))
		if len(raw) > 3<<19 || len(raw) < 5<<18 {
			t.Errorf("%d bytes: over 1.5 MiB, or so far below it that the test proves nothing", len(raw))
		}
		got := lineageRowsOf(t, batch)
		if len(batch.Entities) != maxLineages || len(batch.Edges) != maxLineages {
			t.Fatalf("%d lineages and %d links: none may be dropped", len(batch.Entities), len(batch.Edges))
		}
		bare := 0
		for i, e := range batch.Entities { // in the order of urgency
			r := got[e.ID]
			switch {
			case r.consumers == nil && r.cert == nil && r.renewal.Manager == "":
				bare++
			case bare > 0 || r.consumers == nil || r.cert == nil:
				t.Fatalf("lineage %d: %+v after %d without facts", i, r, bare)
			}
			if len(r.links) != 1 {
				t.Fatalf("lineage %d lost its link", i)
			}
		}
		if bare == 0 || bare == maxLineages {
			t.Errorf("%d lineages without facts", bare)
		}
	})

	t.Run("more links than a batch may have", func(t *testing.T) {
		var rows []certRow
		for i := range 3 {
			row := certRow{lineage: lineage{manager: "certbot", name: fmt.Sprintf("h%d.example.net", i), renewal: certRenewal{Manager: "certbot"}},
				name: fmt.Sprintf("h%d.example.net", i), consumers: certConsumers{Checked: true}}
			for port := range 200 {
				row.served = append(row.served, consumer{service: "service:node-1/systemd/nginx.service", port: 1000*(i+1) + port})
			}
			rows = append(rows, row)
		}
		batch, err := encodeCerts("node-1", scanTime, rows)
		if err != nil {
			t.Fatal(err)
		}
		got := lineageRows(t, batch)
		// A lineage that lost its links would read as served by nobody.
		if a, c := got["certbot/h0.example.net"], got["certbot/h2.example.net"]; len(a.links) != 200 || a.is() != "" || len(c.links) != 0 || c.is() != "limit" {
			t.Errorf("%d links and %q, then %d links and %q", len(a.links), a.is(), len(c.links), c.is())
		}
	})

	t.Run("more listeners than a pass asks", func(t *testing.T) {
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
		if r := got["certbot/moved.example.net"]; asked != maxListeners || r.is() != "limit" {
			t.Errorf("%d listeners asked, %q", asked, r.is())
		}
		if r := got["certbot/site.example.net"]; len(r.links) != maxListeners {
			t.Errorf("%d links", len(r.links))
		}
	})

	t.Run("more names than a listener is asked for", func(t *testing.T) {
		h := newCertHost(t)
		for i := range 60 {
			h.file(fmt.Sprintf("%s/local/h%d.example.net/h%d.example.net.crt", caddyStoreDir, i, i), string(issue(t, issuedAt.Add(time.Duration(i)*time.Hour), fmt.Sprintf("h%d.example.net", i)).pem))
		}
		var many []string
		for i := range 12 {
			many = append(many, fmt.Sprintf("n%d.example.org", i))
		}
		h.certbot("many.example.org", issue(t, issuedAt.Add(-time.Hour), many...), "nginx")
		refuses := h.serve(h.unit("strict.service", "/opt/strict"), refusing)
		answers := h.serveTLS(h.unit("caddy.service", "/usr/bin/caddy"), issue(t, issuedAt, "default.invalid"))
		got := h.scan(scanTime)
		a, _ := refuses.count()
		b, _ := answers.count()
		if a != maxAsks || b != maxAsks {
			t.Errorf("%d and %d connections to one listener in one pass, want %d", a, b, maxAsks)
		}
		// The lineage with twelve names is the most urgent and takes all eight.
		if r := got["certbot/many.example.org"]; r.is() != "limit" {
			t.Errorf("a lineage with more names than are asked for: %q", r.is())
		}
		if r := got["caddy/h0.example.net"]; r.is() != "tls_refused" && r.is() != "limit" {
			t.Errorf("a lineage whose name was not asked for: %q", r.is())
		}
	})

	t.Run("listeners that never answer", func(t *testing.T) {
		h := newCertHost(t)
		h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
		pid := h.unit("proxy.service", "/opt/proxy")
		var all []*endpoint
		for range 24 {
			all = append(all, h.serve(pid, silent))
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
		if r := got["certbot/moved.example.net"]; total >= len(all) || r.is() != "time_budget" {
			t.Errorf("%d of %d listeners asked, %q", total, len(all), r.is())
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
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
	nginx := h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), site)
	h.serve(h.unit("proxy.service", "/opt/proxy"), silent)
	h.certs.Wait = false
	h.certs.handshakeTimeout = 300 * time.Millisecond

	start := time.Now()
	got := h.scan(scanTime)
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Errorf("Collect took %s", took)
	}
	if r := got["certbot/moved.example.net"]; r.is() != "pending" || len(got["certbot/site.example.net"].links) != 0 || r.cert == nil {
		t.Errorf("before the first round ends: %+v, %q", r, r.is())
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
	if r := got["certbot/moved.example.net"]; r.is() != "no_answer" {
		t.Errorf("after the round: %q", r.is())
	}
	if c := h.certs.Cadence(); c != certCadence {
		t.Errorf("cadence %s afterwards", c)
	}
	if n, _ := nginx.count(); n != 2 {
		t.Errorf("%d connections for two names: more than one round", n)
	}
}

func TestARoundEndsWhenTheAgentStops(t *testing.T) {
	h := newCertHost(t)
	h.certbot("moved.example.net", issue(t, issuedAt, "moved.example.net"), "nginx")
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
	got := h.scan(scanTime.Add(time.Minute))
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the round went on for %s after the agent stopped", took)
	}
	if r := got["certbot/moved.example.net"]; r.is() != "time_budget" {
		t.Errorf("a round that was cut short must not read as checked: %q", r.is())
	}
}

func TestAScanNeedsLittleMemory(t *testing.T) {
	h := newCertHost(t)
	var all []*issued
	for i := range 20 {
		c := issue(t, issuedAt.Add(time.Duration(i)*time.Hour), fmt.Sprintf("h%d.example.net", i))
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
	got := lineageRows(t, batch)
	if len(got) != 20 || len(got["certbot/h0.example.net"].links) != 12 || len(got["certbot/h19.example.net"].links) != 1 {
		t.Fatalf("%d lineages; %d links by handshake, %d by configuration", len(got), len(got["certbot/h0.example.net"].links), len(got["certbot/h19.example.net"].links))
	}
	t.Logf("peak live heap grew by %d KiB, test servers included", grew>>10)
	if grew > 2<<20 {
		t.Errorf("a scan with 20 lineages, 12 TLS listeners and 3 MB of configuration held %d KiB", grew>>10)
	}
}
