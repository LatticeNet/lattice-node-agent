package collect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Whether a certificate is unused cannot be seen; only that everything which
// could use it was looked at and does not. So the default is "not known": a
// lineage reads as checked only when every service of the host is accounted
// for, and each doubt has a reason. A wrong "unused" makes somebody delete a
// certificate in use.

const (
	handshakeTimeout = 2 * time.Second
	passBudget       = 20 * time.Second
	maxListeners     = 64
	// maxAsks is how many names one listener is asked for in one pass.
	maxAsks = 8
	// handshakeWorkers is how many listeners are asked at the same time. Each
	// of them still sees one connection at a time.
	handshakeWorkers = 4
	// poolPorts is the number of loopback ports above which a service is a
	// proxy pool, which is not asked port by port.
	poolPorts = 16

	configWindow   = 64 << 10
	configOverlap  = 8 << 10 // longer than a directive with the longest path
	maxConfigBytes = 8 << 20
	maxConfigFiles = 64
	maxConfigCerts = 64
)

// tlsProgram is a server that reads its certificates from files its
// configuration names. The patterns match the certificate and never the key.
// A configuration is read to find links only: that it names no certificate of
// a lineage proves nothing, because the server may have been started with
// another file.
type tlsProgram struct {
	exe     string
	files   []string       // where its packages put the configuration
	cert    *regexp.Regexp // captures the path of a certificate file
	include *regexp.Regexp // captures a pattern of further files
	dir     string         // what a relative path is relative to; empty when unknown
}

var tlsPrograms = []*tlsProgram{
	{
		exe: "nginx", files: []string{"/etc/nginx/nginx.conf"}, dir: "/etc/nginx",
		// Neither pattern takes the semicolon, which is where the next
		// directive on the same line begins.
		cert:    regexp.MustCompile(`(?m)(?:^|[;{}])[ \t]*ssl_certificate[ \t]+([^;{}]+)`),
		include: regexp.MustCompile(`(?m)(?:^|[;{}])[ \t]*include[ \t]+([^;{}]+)`),
	},
	{
		exe:   "sing-box",
		files: []string{"/etc/sing-box/config.json", "/etc/sing-box/conf/*.json"},
		cert:  regexp.MustCompile(`"certificate_path"\s*:\s*"([^"]*)"`),
	},
	{
		exe:   "xray",
		files: []string{"/usr/local/etc/xray/*.json", "/etc/xray/*.json", "/etc/xray/conf/*.json"},
		cert:  regexp.MustCompile(`"certificateFile"\s*:\s*"([^"]*)"`),
	},
	{
		exe:   "hysteria",
		files: []string{"/etc/hysteria/*.yaml", "/etc/hysteria/*.yml", "/etc/hysteria/*.json"},
		cert:  regexp.MustCompile(`(?m)^[ \t]*"?cert"?[ \t]*:[ \t]*"?([^"\s,#]+)`),
	},
	{
		exe:   "dnsproxy",
		files: []string{"/etc/dnsproxy/*.yaml", "/etc/dnsproxy/*.yml"},
		cert:  regexp.MustCompile(`(?m)^[ \t]*tls-crt[ \t]*:[ \t]*"?([^"\s#]+)`),
	},
}

// Programs and units that are known not to serve a certificate. The lists
// excuse a service for having no listener to ask, and the first two also for
// holding UDP sockets. A TCP listener is asked whoever owns it, except sshd's.
var (
	// plumbingUnits are units of the operating system, by name, and only
	// when their unit file came with a package.
	plumbingUnits = []string{
		"systemd-*", "dbus*", "user@*", "getty@*", "serial-getty@*", "cron", "crond", "atd", "chrony", "chronyd",
		"rsyslog", "polkit", "irqbalance", "acpid", "qemu-guest-agent", "unattended-upgrades", "networkd-dispatcher", "NetworkManager",
	}
	// tlsSystemdUnits match systemd-* and serve the journal over HTTPS.
	tlsSystemdUnits = []string{"systemd-journal-gatewayd", "systemd-journal-remote", "systemd-journal-upload"}
	// sessionPrograms are what a login leaves running outside any unit.
	sessionPrograms = []string{"sshd", "sshd-session", "bash", "zsh", "sh", "dash", "fish", "tmux", "screen", "sudo", "su", "login"}
	// quietPrograms have no listener and serve nothing over TLS.
	quietPrograms = []string{"lattice-agent", "sshd", "dockerd", "containerd", "containerd-shim-runc-v2", "node_exporter", "nezha-agent"}
)

func plumbingUnit(u unitStatus) bool {
	name := strings.TrimSuffix(u.name, ".service")
	if u.origin != "package" || slices.ContainsFunc(tlsSystemdUnits, func(p string) bool { return strings.HasPrefix(name, p) }) {
		return false
	}
	return slices.ContainsFunc(plumbingUnits, func(p string) bool {
		ok, _ := path.Match(p, name)
		return ok
	})
}

// configLeaves reads the certificate files the configuration of p names.
func configLeaves(f *hostFiles, p *tlsProgram) ([]*certLeaf, error) {
	var queue []string
	for _, pattern := range p.files {
		found, err := f.glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("list the configuration of %s: %w", p.exe, err)
		}
		queue = append(queue, found...)
	}
	seen := map[string]bool{}
	certs := map[string]bool{}
	buf := make([]byte, configWindow)
	for len(queue) > 0 && len(seen) < maxConfigFiles {
		file := queue[0]
		queue = queue[1:]
		if seen[file] {
			continue
		}
		seen[file] = true
		var includes []string
		err := scanWindows(f, file, buf, func(window []byte, last bool) {
			for _, m := range p.cert.FindAllSubmatchIndex(window, -1) {
				if m[1] == len(window) && !last {
					continue // cut by the window; the next one has it whole
				}
				certs[strings.Trim(strings.TrimSpace(string(window[m[2]:m[3]])), `'"`)] = true
			}
			if p.include == nil {
				return
			}
			for _, m := range p.include.FindAllSubmatchIndex(window, -1) {
				if m[1] == len(window) && !last {
					continue
				}
				pattern := strings.Trim(strings.TrimSpace(string(window[m[2]:m[3]])), `'"`)
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(p.dir, pattern)
				}
				includes = append(includes, pattern)
			}
		})
		switch {
		case errors.Is(err, errScanBudget):
			queue, includes = nil, nil // what was found so far still links
		case err != nil && !absent(err):
			return nil, fmt.Errorf("read the configuration of %s: %w", p.exe, err)
		}
		for _, pattern := range includes {
			found, err := f.glob(pattern)
			if err != nil {
				return nil, fmt.Errorf("list the configuration of %s: %w", p.exe, err)
			}
			queue = append(queue, found...)
		}
	}

	paths := make([]string, 0, len(certs))
	for name := range certs {
		paths = append(paths, name)
	}
	slices.Sort(paths)
	var out []*certLeaf
	for _, name := range paths[:min(len(paths), maxConfigCerts)] {
		if !filepath.IsAbs(name) && p.dir != "" {
			name = filepath.Join(p.dir, name)
		}
		if !filepath.IsAbs(name) || strings.ContainsAny(name, "$\\") {
			continue // a variable, an escape, or relative to a directory nobody told us
		}
		leaf, err := f.leaf(name)
		switch {
		case err == nil:
			out = append(out, leaf)
		case errors.Is(err, errScanBudget):
			return out, nil
		case !absent(err):
			return nil, fmt.Errorf("read a certificate %s names: %w", p.exe, err)
		}
	}
	return out, nil
}

// scanWindows shows a file to each through a window that moves over it, so
// that a configuration of any size costs the same memory. Windows overlap,
// and a window that does not start the file starts at a line.
func scanWindows(f *hostFiles, name string, buf []byte, each func(window []byte, last bool)) error {
	file, err := f.open(name, maxConfigBytes)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	kept := 0
	for {
		n, err := io.ReadFull(file, buf[kept:])
		last := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !last {
			return fmt.Errorf("read %s: %w", name, err)
		}
		window := buf[:kept+n]
		start := 0
		if kept > 0 {
			start = bytes.IndexByte(window[:kept], '\n') + 1
		}
		each(window[start:], last)
		if last {
			return nil
		}
		kept = copy(buf, window[len(window)-configOverlap:])
	}
}

// localService is a service of this host as the certificate collector sees
// it, under the id the units and containers collectors give it.
type localService struct {
	id        string
	program   *tlsProgram // whose configuration may link it to a lineage
	listeners []listener
	// doubt says why the service is not accounted for whatever its listeners
	// answer. It is empty for a service that only has listeners to ask, or
	// that is known to serve nothing.
	doubt string
}

// listener is one TCP socket to ask. The key names the socket of one run of
// one service: an answer is used only for the key it was given to, so what a
// service said does not outlive it at an address another one takes over.
type listener struct {
	at  netip.AddrPort
	key string
}

// run is the process that stands for a service: its first one.
type run struct {
	pid   int
	exe   string
	exact bool // exe is where the kernel's link leads, not a name the process gave itself
}

// localServices lists every service that has to be accounted for before a
// certificate may read as unused: what runs, what is enabled and stopped, and
// every container that has not exited for good.
func (c *CertCollector) localServices(nodeID string, at time.Time, view *hostView, units []unitStatus, containers []DockerContainerSummary) []localService {
	local := c.localAddrs()
	procRoot := cmp.Or(c.Roster.ProcRoot, "/proc")
	programs := map[owner]*tlsProgram{}
	for _, p := range view.processes {
		for _, known := range tlsPrograms {
			if p.exe == known.exe && programs[p.owner] == nil {
				programs[p.owner] = known
			}
		}
	}
	unitByName := make(map[string]unitStatus, len(units))
	for _, u := range units {
		unitByName[u.name] = u
	}

	var out []localService
	seenUDP := map[string]time.Time{}
	// add judges one running service. excused says that it may have no
	// listener, plumbing that it may also hold UDP sockets.
	add := func(id string, first run, program *tlsProgram, sockets []socket, udp, excused, plumbing bool, doubt string) {
		s := localService{id: id, program: program, doubt: doubt}
		// A proxy opens a UDP socket per upstream and closes it again. Seen
		// once, it counts for as long as an answer of a listener does.
		if udp {
			seenUDP[id] = at
		} else if last, ok := c.udpSeen[id]; ok && at.Sub(last) >= 0 && at.Sub(last) < handshakeEvery {
			seenUDP[id], udp = last, true
		}
		if udp && !plumbing {
			s.doubt = cmp.Or(s.doubt, "udp_listener")
		}
		start, started := processStart(procRoot, first.pid)
		loopback, tcp := 0, 0
		for _, sock := range sockets {
			if sock.proto != "tcp" {
				continue
			}
			tcp++
			if a, err := netip.ParseAddr(sock.addr); err == nil && a.IsLoopback() {
				loopback++
			}
		}
		for _, sock := range sockets {
			if sock.proto != "tcp" {
				continue
			}
			var addrs []netip.Addr
			switch addr, err := netip.ParseAddr(sock.addr); {
			case sock.addr == "*": // one socket for both families
				addrs = []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback()}
			case sock.addr == "" || (err == nil && addr == netip.IPv4Unspecified()):
				addrs = []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}
			case err == nil && addr == netip.IPv6Unspecified():
				addrs = []netip.Addr{netip.IPv6Loopback()}
			case err == nil && addr.IsLoopback() && loopback > poolPorts:
				s.doubt = cmp.Or(s.doubt, "pool")
			// ss prints a link-local address without its interface, and an
			// address the host has lost would be dialled across the network.
			case err != nil || addr.IsLinkLocalUnicast() || (!addr.IsLoopback() && !local[addr]):
				s.doubt = cmp.Or(s.doubt, "not_local")
			default:
				addrs = []netip.Addr{addr}
			}
			switch {
			case len(addrs) == 0:
			// sshd logs every connection that is not SSH, and SSH Guard
			// reads that log. Only the real one is taken at its word.
			case first.exe == "sshd":
				if !first.exact {
					s.doubt = cmp.Or(s.doubt, "unknown_service")
				}
			// A connection to a socket a systemd manager holds starts the
			// service that waits behind it.
			case first.exe == "systemd":
				s.doubt = cmp.Or(s.doubt, "socket_activated")
			case !started:
				s.doubt = cmp.Or(s.doubt, "pending")
			default:
				for _, addr := range addrs {
					l := listener{at: netip.AddrPortFrom(addr, uint16(sock.port))} // #nosec G115 -- a port number ss or Docker printed
					l.key = fmt.Sprintf("%s %d.%d %s", id, first.pid, start, l.at)
					if !slices.Contains(s.listeners, l) {
						s.listeners = append(s.listeners, l)
					}
				}
			}
		}
		if tcp == 0 && !excused {
			s.doubt = cmp.Or(s.doubt, "unknown_service")
		}
		if len(s.listeners) > 0 || s.doubt != "" {
			out = append(out, s)
		}
	}
	runOf := func(o owner) run {
		p := view.first[o]
		return run{pid: p.pid, exe: p.exe, exact: p.linked}
	}
	quiet := func(r run) bool { return r.exact && slices.Contains(quietPrograms, r.exe) }

	running := map[string]bool{}
	for _, o := range view.owners(ownerUnit) {
		running[o.name] = true
		u, listed := unitByName[o.name]
		plumbing := listed && plumbingUnit(u)
		add(serviceID(nodeID, "systemd", o.name), runOf(o), programs[o], view.sockets[o], view.udp[o], plumbing || quiet(runOf(o)), plumbing, "")
	}
	if o := (owner{kind: ownerInit}); len(view.sockets[o]) > 0 {
		add(serviceID(nodeID, "systemd", "init.scope"), run{pid: view.first[o].pid, exe: "systemd"}, nil, view.sockets[o], false, true, true, "")
	}
	for _, u := range units {
		enabled := u.enabled == "enabled" || u.enabled == "enabled-runtime"
		if running[u.name] || !enabled || u.typ == "oneshot" || plumbingUnit(u) {
			continue
		}
		// Nothing runs, so only the unit's name says which program it is.
		name, _, _ := strings.Cut(strings.TrimSuffix(u.name, ".service"), "@")
		s := localService{id: serviceID(nodeID, "systemd", u.name), doubt: "stopped"}
		if i := slices.IndexFunc(tlsPrograms, func(p *tlsProgram) bool { return p.exe == name }); i >= 0 {
			s.program = tlsPrograms[i]
		}
		out = append(out, s)
	}
	for _, o := range view.owners(ownerUserUnit) {
		add(serviceID(nodeID, "systemd-user", o.uid, o.name), runOf(o), nil, view.sockets[o], view.udp[o], false, false, "")
	}
	for _, o := range view.owners(ownerProcess) {
		if view.lasting[o] == 0 && len(view.sockets[o]) == 0 {
			continue // a command somebody typed
		}
		session := view.first[o].linked && slices.Contains(sessionPrograms, o.name)
		add(serviceID(nodeID, "process", o.uid, o.name), runOf(o), nil, view.sockets[o], view.udp[o], session || quiet(runOf(o)), session, "")
	}

	listed := map[string]bool{}
	for _, g := range groupContainers(nodeID, containers) {
		var sockets []socket
		var first run
		doubt, udp, live := "", false, false
		for _, m := range g.members {
			o := owner{kind: ownerContainer, name: m.ID}
			listed[m.ID] = true
			switch m.State {
			case "exited": // down for good; one that restarts is in another state
				continue
			case "running":
			default:
				doubt = cmp.Or(doubt, "stopped")
			}
			live = true
			// What a container calls sshd is the container's business: no
			// exception for it.
			if p, ok := view.first[o]; ok && (first.pid == 0 || p.pid < first.pid) {
				first = run{pid: p.pid, exe: p.exe}
			}
			udp = udp || view.udp[o]
			sockets = append(sockets, view.sockets[o]...)
			for _, p := range m.Ports {
				switch {
				// Reachable in the container's network, where nobody here
				// can ask.
				case p.PublicPort == 0:
					doubt = cmp.Or(doubt, "private_port")
				case p.Type == "udp":
					udp = udp || p.PublicPort != 53
				default:
					sockets = append(sockets, socket{proto: p.Type, addr: p.IP, port: p.PublicPort})
				}
			}
		}
		if live {
			add(g.id, first, nil, sockets, udp, false, false, doubt)
		}
	}
	// Podman, containerd or a second Docker daemon: what such a container
	// listens on inside its own network is not known here.
	for _, o := range view.owners(ownerContainer) {
		if !listed[o.name] {
			first := runOf(o)
			first.exact = false
			add(serviceID(nodeID, "container", truncateString(o.name, 12)), first, nil, view.sockets[o], view.udp[o], false, false, "unknown_service")
		}
	}
	c.udpSeen = seenUDP
	slices.SortFunc(out, func(a, b localService) int { return cmp.Compare(a.id, b.id) })
	return out
}

// localAddrs lists the addresses of this host. A listener bound to any other
// address is not dialled.
func (c *CertCollector) localAddrs() map[netip.Addr]bool {
	list := c.interfaceAddrs
	if list == nil {
		list = net.InterfaceAddrs
	}
	out := map[netip.Addr]bool{}
	addrs, _ := list()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(n.IP); ok {
				out[addr.Unmap()] = true
			}
		}
	}
	return out
}

// handshakeFunc asks one listener for the certificate it presents for a name.
type handshakeFunc func(ctx context.Context, address, serverName string) (*x509.Certificate, error)

// tlsHandshake opens one connection, reads the leaf and closes with a
// close_notify. Nothing is verified, because the certificate is the data here
// and nothing is sent over the connection.
func tlsHandshake(ctx context.Context, address, serverName string) (*x509.Certificate, error) {
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // #nosec G402 -- reads the certificate a local listener presents; sends nothing and trusts nothing
		MinVersion:         tls.VersionTLS12,
	})
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("handshake with %s: %w", address, err)
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("handshake with %s: no certificate", address)
	}
	return certs[0], nil
}

// listenerLook is what one listener showed during a pass. Only two answers
// settle a name: a handshake that completed, and bytes that are not TLS.
type listenerLook struct {
	plain  bool            // it does not speak TLS, so no name would get a certificate
	done   map[string]bool // names a handshake completed for
	leaves []*certLeaf     // the distinct certificates it presented
	failed string          // why a name got no such answer
}

// consumerPass is the result of one round of handshakes. It is not changed
// after the pass hands it over.
type consumerPass struct {
	key     string
	at      time.Time
	names   map[string]bool         // the names every listener was asked for
	looks   map[string]listenerLook // by the key of the listener
	targets map[CertTarget]*certLeaf
}

// passPlan is what a pass is to do.
type passPlan struct {
	key       string
	listeners []listener
	names     []string // of the most urgent lineage first; maxAsks of them are asked
	targets   []CertTarget
}

// runPass asks every address for the names, one connection per address at a
// time, and then the targets. It stops asking an address that stays silent,
// cannot be reached or shows that it does not speak TLS, and it never asks
// twice.
func (c *CertCollector) runPass(ctx context.Context, plan passPlan, at time.Time) *consumerPass {
	handshake, perHandshake := c.handshake, c.handshakeTimeout
	if handshake == nil {
		handshake = tlsHandshake
	}
	if perHandshake <= 0 {
		perHandshake = handshakeTimeout
	}
	names := plan.names[:min(len(plan.names), maxAsks)]
	result := &consumerPass{
		key: plan.key, at: at, names: map[string]bool{},
		looks: make(map[string]listenerLook, len(plan.listeners)), targets: map[CertTarget]*certLeaf{},
	}
	for _, n := range names {
		result.names[n] = true
	}
	// ask returns the certificate, or why there is none: "plain" for bytes
	// that are not TLS, otherwise the reason the name stays open.
	ask := func(address, name string) (*certLeaf, string) {
		hctx, cancel := context.WithTimeout(ctx, perHandshake)
		defer cancel()
		cert, err := handshake(hctx, address, name)
		var notTLS tls.RecordHeaderError
		var network net.Error
		var op *net.OpError
		switch {
		case err == nil:
			return newCertLeaf(cert), ""
		case over(ctx):
			return nil, "time_budget"
		case errors.As(err, &notTLS):
			return nil, "plain"
		// Silence, or a connection that was never made, which says nothing
		// about the listener.
		case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout(),
			errors.As(err, &op) && op.Op == "dial":
			return nil, "no_answer"
		}
		return nil, "tls_refused" // an alert, a close or a reset
	}

	byAddr := map[netip.AddrPort][]string{}
	var addrs []netip.AddrPort
	for _, l := range plan.listeners {
		if _, seen := byAddr[l.at]; !seen {
			addrs = append(addrs, l.at)
		}
		byAddr[l.at] = append(byAddr[l.at], l.key)
	}
	var mu sync.Mutex
	var workers sync.WaitGroup
	queue := make(chan netip.AddrPort)
	for range handshakeWorkers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for addr := range queue {
				look := listenerLook{done: map[string]bool{}}
				seen := map[string]bool{}
			asking:
				for _, name := range names {
					leaf, why := ask(addr.String(), name)
					switch why {
					case "":
						look.done[name] = true
						if !seen[leaf.SHA256] {
							seen[leaf.SHA256] = true
							look.leaves = append(look.leaves, leaf)
						}
					case "plain":
						look.plain = true
						break asking
					case "tls_refused": // another name may still get a certificate
						look.failed = cmp.Or(look.failed, why)
					default:
						look.failed = why
						break asking
					}
				}
				mu.Lock()
				for _, key := range byAddr[addr] {
					result.looks[key] = look
				}
				mu.Unlock()
			}
		}()
	}
	for _, addr := range addrs {
		queue <- addr
	}
	close(queue)
	workers.Wait()

	for _, t := range plan.targets {
		if leaf, _ := ask(t.Address, t.ServerName); leaf != nil {
			result.targets[t] = leaf
		} else if !over(ctx) {
			result.targets[t] = nil
		}
	}
	return result
}

// over reports whether the pass has ended. The deadline is compared with the
// clock, because a context reports its own only once its timer has run, and a
// listener the pass never reached must not read as one that stayed silent.
func over(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return ctx.Err() != nil || (ok && !time.Now().Before(deadline))
}

// consumer is one service that serves a lineage.
type consumer struct {
	service string
	port    int // 0 when the configuration says so and no handshake did
	current *bool
}

// doubtOrder is the order in which the reason of a lineage is picked when
// several things leave it open.
var doubtOrder = []string{
	"units_unknown", "containers_unknown", "pending", "time_budget", "limit", "pool", "not_local", "socket_activated",
	"stopped", "private_port", "udp_listener", "no_answer", "tls_refused", "unknown_service", "wildcard", "no_name",
}

// firstDoubt returns the one of two reasons that comes first in doubtOrder.
func firstDoubt(a, b string) string {
	if a == "" || (b != "" && slices.Index(doubtOrder, b) < slices.Index(doubtOrder, a)) {
		return b
	}
	return a
}

// findConsumers finds who serves leaf, and lists the services that are not
// accounted for, each with its reason. A service is accounted for when it is
// linked to the lineage, which settles what it does with it, or when nothing
// about it is in doubt and every listener it has answered every name of the
// lineage with a completed handshake or with bytes that are not TLS.
func findConsumers(leaf *certLeaf, known map[string]bool, services []localService, skipped map[string]bool,
	configs map[*tlsProgram][]*certLeaf, pass *consumerPass) ([]consumer, map[string]string) {
	names, _ := leaf.askNames()
	open := map[string]string{}
	var out []consumer
	for _, s := range services {
		linked := false
		for _, named := range configs[s.program] {
			if is, current := leaf.version(named, known); is {
				// The file is what the service will load, not what it has
				// loaded: only an old copy says something about the service.
				c := consumer{service: s.id}
				if !current {
					c.current = &current
				}
				out, linked = append(out, c), true
			}
		}
		why := s.doubt
		for _, l := range s.listeners {
			var look listenerLook
			asked := false
			if pass != nil && !skipped[l.key] {
				look, asked = pass.looks[l.key]
			}
			for _, shown := range look.leaves {
				if is, current := leaf.version(shown, known); is {
					out, linked = append(out, consumer{service: s.id, port: int(l.at.Port()), current: &current}), true
				}
			}
			switch {
			case skipped[l.key]:
				why = firstDoubt(why, "limit")
			case !asked: // no pass yet, or a listener that appeared after it began
				why = firstDoubt(why, "pending")
			case look.plain || !slices.ContainsFunc(names, func(n string) bool { return !look.done[n] }):
			case look.failed != "":
				why = firstDoubt(why, look.failed)
			case len(pass.names) < maxAsks: // a lineage that appeared after the pass began
				why = firstDoubt(why, "pending")
			default: // more names on this host than one listener is asked for
				why = firstDoubt(why, "limit")
			}
		}
		if why != "" && !linked {
			open[s.id] = why
		}
	}
	return mergeConsumers(out), open
}

// mergeConsumers keeps one entry per service and port. A handshake says more
// than the configuration, and the current certificate more than an old one.
func mergeConsumers(all []consumer) []consumer {
	slices.SortStableFunc(all, func(a, b consumer) int {
		return cmp.Or(cmp.Compare(a.service, b.service), cmp.Compare(a.port, b.port))
	})
	var out []consumer
	for _, c := range all {
		last := len(out) - 1
		switch {
		case last < 0 || out[last].service != c.service:
			out = append(out, c)
		case out[last].port == 0:
			if c.port > 0 || c.current != nil { // a handshake replaces the configuration
				out[last] = c
			}
		case out[last].port != c.port:
			out = append(out, c)
		case c.current != nil && *c.current:
			out[last] = c
		}
	}
	return out
}

func (c consumer) attrs() map[string]string {
	attrs := map[string]string{"how": "config"}
	if c.port > 0 {
		attrs["how"], attrs["port"] = "handshake", strconv.Itoa(c.port)
	}
	if c.current != nil {
		attrs["current"] = strconv.FormatBool(*c.current)
	}
	return attrs
}
