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
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	handshakeTimeout = 2 * time.Second
	passBudget       = 20 * time.Second
	maxListeners     = 64
	// maxHandshakes bounds one pass over all listeners together. A node with
	// three lineages and twenty listeners needs about a hundred.
	maxHandshakes = 512
	// handshakeWorkers is how many listeners are asked at the same time. Each
	// of them still sees one connection at a time.
	handshakeWorkers   = 4
	maxNamesPerLineage = 2
	// poolPorts is the number of loopback ports above which a service is a
	// proxy pool: a thousand local exits, none of which serves a certificate.
	poolPorts = 16

	configWindow     = 64 << 10
	configOverlap    = 8 << 10 // longer than a directive with the longest path
	maxConfigBytes   = 8 << 20
	maxConfigFiles   = 256
	maxConfigCerts   = 64
	inlineCertMarker = "-----BEGIN CERTIFICATE-----"
)

// tlsProgram is a server that reads its certificates from files its
// configuration names. The patterns match the certificate and never the key.
type tlsProgram struct {
	exe     string
	files   []string       // where its packages put the configuration
	cert    *regexp.Regexp // captures the path of a certificate file
	include *regexp.Regexp // captures a pattern of further files
	dir     string         // what a relative path is relative to; empty when unknown
	// oneCert programs take a single certificate for all their listeners, so
	// what one TCP listener presents is what the QUIC listener presents.
	oneCert bool
}

var tlsPrograms = []*tlsProgram{
	{
		exe: "nginx", files: []string{"/etc/nginx/nginx.conf"}, dir: "/etc/nginx",
		cert:    regexp.MustCompile(`(?m)(?:^|[;{}])[ \t]*ssl_certificate[ \t]+([^;]+);`),
		include: regexp.MustCompile(`(?m)(?:^|[;{}])[ \t]*include[ \t]+([^;]+);`),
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
		files: []string{"/etc/hysteria/config.yaml", "/etc/hysteria/config.yml", "/etc/hysteria/config.json"},
		cert:  regexp.MustCompile(`(?m)^[ \t]*"?cert"?[ \t]*:[ \t]*"?([^"\s,#]+)`), oneCert: true,
	},
	{
		exe:   "dnsproxy",
		files: []string{"/etc/dnsproxy/*.yaml", "/etc/dnsproxy/*.yml"},
		cert:  regexp.MustCompile(`(?m)^[ \t]*tls-crt[ \t]*:[ \t]*"?([^"\s#]+)`), oneCert: true,
	},
}

// programConfig is what the configuration of one program names.
type programConfig struct {
	complete bool        // every file was read and every certificate in it
	leaves   []*certLeaf // of the certificate files it names
}

// readConfig reads the configuration of p as far as it can. It is complete
// only when nothing was left out: then a certificate that is not in leaves is
// not served by p, however its listeners behave.
func (c *CertCollector) readConfig(p *tlsProgram) programConfig {
	complete := true
	var queue []string
	for _, pattern := range p.files {
		found, err := filepath.Glob(filepath.Join(c.Root, pattern))
		if err != nil {
			complete = false
		}
		for _, f := range found {
			queue = append(queue, strings.TrimPrefix(f, c.Root))
		}
	}
	if len(queue) == 0 {
		return programConfig{} // started with a file this collector does not know
	}
	seen := map[string]bool{}
	certs := map[string]bool{}
	buf := make([]byte, configWindow)
	for len(queue) > 0 {
		file := queue[0]
		queue = queue[1:]
		if seen[file] {
			continue
		}
		if seen[file] = true; len(seen) > maxConfigFiles {
			complete = false
			break
		}
		err := c.scanFile(file, buf, func(window []byte, last bool) {
			if bytes.Contains(window, []byte(inlineCertMarker)) {
				complete = false // a certificate written into the configuration itself
			}
			for _, m := range p.cert.FindAllSubmatchIndex(window, -1) {
				if m[1] == len(window) && !last {
					continue // cut by the window; the next one has it whole
				}
				certs[strings.Trim(strings.TrimSpace(string(window[m[2]:m[3]])), `'"`)] = true
			}
			if p.include == nil {
				return
			}
			for _, m := range p.include.FindAllSubmatch(window, -1) {
				pattern := strings.Trim(strings.TrimSpace(string(m[1])), `'"`)
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(p.dir, pattern)
				}
				found, err := filepath.Glob(filepath.Join(c.Root, pattern))
				if err != nil {
					complete = false
				}
				for _, f := range found {
					queue = append(queue, strings.TrimPrefix(f, c.Root))
				}
			}
		})
		if err != nil {
			complete = false
		}
	}

	out := programConfig{}
	paths := make([]string, 0, len(certs))
	for path := range certs {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	for i, path := range paths {
		if !filepath.IsAbs(path) && p.dir != "" {
			path = filepath.Join(p.dir, path)
		}
		// A variable, an escape or a path relative to a directory nobody told
		// us: the file it means cannot be found.
		if i >= maxConfigCerts || !filepath.IsAbs(path) || strings.ContainsAny(path, "$\\") {
			complete = false
			continue
		}
		leaf, err := c.readLeaf(path)
		if err != nil {
			complete = false
			continue
		}
		out.leaves = append(out.leaves, leaf)
	}
	out.complete = complete
	return out
}

// scanFile shows a file to each through a window that moves over it, so that
// a configuration of any size costs the same memory. Windows overlap, and a
// window that does not start the file starts at a line.
func (c *CertCollector) scanFile(path string, buf []byte, each func(window []byte, last bool)) error {
	f, err := c.open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	kept, total := 0, 0
	for {
		n, err := io.ReadFull(f, buf[kept:])
		last := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !last {
			return fmt.Errorf("read %s: %w", path, err)
		}
		window := buf[:kept+n]
		start := 0
		if kept > 0 {
			start = bytes.IndexByte(window[:kept], '\n') + 1
		}
		each(window[start:], last)
		if total += n; last {
			return nil
		}
		if total > maxConfigBytes {
			return fmt.Errorf("read %s: larger than %d bytes", path, maxConfigBytes)
		}
		kept = copy(buf, window[len(window)-configOverlap:])
	}
}

// localService is a service of this host as the certificate collector sees
// it: where a local client reaches it, and what is known about its program.
type localService struct {
	id      string
	program *tlsProgram // set when a system unit runs a program whose configuration can be read
	known   bool        // runs such a program at all, in a unit or a container
	tcp     []netip.AddrPort
	quic    bool // listens on UDP, where a handshake of this collector does not reach
	far     bool // has a listener that cannot be reached from this host
}

// localServices lists every service that listens, under the id the units and
// containers collectors give it.
func (c *CertCollector) localServices(nodeID string, view *hostView, containers []DockerContainerSummary) []localService {
	local := c.localAddrs()
	programs := map[owner]*tlsProgram{}
	for _, p := range view.processes {
		for _, known := range tlsPrograms {
			if p.exe == known.exe && programs[p.owner] == nil {
				programs[p.owner] = known
			}
		}
	}

	var out []localService
	add := func(id string, program *tlsProgram, unit bool, sockets []socket) {
		s := localService{id: id, known: program != nil}
		if unit {
			s.program = program
		}
		loopback := 0
		for _, sock := range sockets {
			if a, err := netip.ParseAddr(sock.addr); err == nil && a.IsLoopback() && sock.proto == "tcp" {
				loopback++
			}
		}
		wildcard := map[int]bool{}
		for _, sock := range sockets {
			if sock.proto == "tcp" && (sock.addr == "*" || sock.addr == "0.0.0.0" || sock.addr == "") {
				wildcard[sock.port] = true
			}
		}
		for _, sock := range sockets {
			if sock.proto == "udp" {
				// Port 53 is DNS, which carries no certificate.
				s.quic = s.quic || sock.port != 53
				continue
			}
			addr := netip.IPv4Unspecified()
			if sock.addr != "*" && sock.addr != "" {
				var err error
				if addr, err = netip.ParseAddr(sock.addr); err != nil {
					s.far = true
					continue
				}
			}
			switch {
			case addr.IsLoopback():
				if loopback > poolPorts {
					continue
				}
			case addr == netip.IPv4Unspecified():
				addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
			case addr == netip.IPv6Unspecified():
				if wildcard[sock.port] {
					continue // the same server on both families
				}
				addr = netip.IPv6Loopback()
			// ss prints a link-local address without its interface, and an
			// address the host has lost would be dialled across the network.
			case addr.IsLinkLocalUnicast() || !local[addr]:
				s.far = true
				continue
			}
			if at := netip.AddrPortFrom(addr, uint16(sock.port)); !slices.Contains(s.tcp, at) { // #nosec G115 -- a port number ss or Docker printed
				s.tcp = append(s.tcp, at)
			}
		}
		if len(s.tcp) > 0 || s.quic || s.far {
			out = append(out, s)
		}
	}

	// Not systemd's own sockets: a connection to one starts the service that
	// waits behind it.
	for _, kind := range []ownerKind{ownerUnit, ownerUserUnit, ownerProcess} {
		for _, o := range view.owners(kind) {
			// sshd logs every connection that is not SSH, and SSH Guard reads
			// that log.
			if view.first[o].exe == "sshd" {
				continue
			}
			id := ""
			switch kind {
			case ownerUnit:
				id = serviceID(nodeID, "systemd", o.name)
			case ownerUserUnit:
				id = serviceID(nodeID, "systemd-user", o.uid, o.name)
			case ownerProcess:
				id = serviceID(nodeID, "process", o.uid, o.name)
			}
			add(id, programs[o], kind == ownerUnit, slices.Concat(view.sockets[o], view.highUDP[o]))
		}
	}
	listed := map[string]bool{}
	for _, g := range groupContainers(nodeID, containers) {
		sockets := g.published()
		var program *tlsProgram
		for _, m := range g.members {
			o := owner{kind: ownerContainer, name: m.ID}
			listed[m.ID] = true
			sockets = append(sockets, view.sockets[o]...)
			program = cmp.Or(program, programs[o])
		}
		add(g.id, program, false, sockets)
	}
	for _, o := range view.owners(ownerContainer) {
		if !listed[o.name] {
			add(serviceID(nodeID, "container", truncateString(o.name, 12)), programs[o], false, view.sockets[o])
		}
	}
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

// dialError is a connection that was never made. Whatever went wrong on this
// side says nothing about the listener.
type dialError struct{ error }

func (e dialError) Unwrap() error { return e.error }

// tlsHandshake opens one connection, reads the leaf and closes with a
// close_notify. Nothing is verified, because the certificate is the data here
// and nothing is sent over the connection.
func tlsHandshake(ctx context.Context, address, serverName string) (*x509.Certificate, error) {
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, dialError{fmt.Errorf("dial %s: %w", address, err)}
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

type lookState int

const (
	lookDone   lookState = iota // every name it was asked for got an answer
	lookSilent                  // it said nothing in time, or could not be reached
	lookCut                     // the pass ended first
)

// listenerLook is what one listener showed during a pass.
type listenerLook struct {
	state  lookState
	every  bool            // it refused or does not speak TLS: no name would get a certificate
	asked  map[string]bool // names it answered, with a certificate or without
	leaves []*certLeaf     // the distinct certificates it presented
}

// consumerPass is the result of one round of handshakes. It is not changed
// after the pass hands it over.
type consumerPass struct {
	key       string
	at        time.Time
	names     map[string]bool // every name of the round
	perLook   int             // names each listener was asked for at most
	listeners map[netip.AddrPort]listenerLook
	targets   map[CertTarget]*certLeaf // nil for a target that presented nothing
}

// passPlan is what a pass is to do.
type passPlan struct {
	key       string
	listeners []netip.AddrPort
	names     []string // the most urgent lineage first
	targets   []CertTarget
}

// runPass asks every listener for every name, one connection per listener at
// a time, and then the targets. It stops asking a listener that stays silent
// or shows that it does not speak TLS, and it never asks twice.
func (c *CertCollector) runPass(ctx context.Context, plan passPlan, at time.Time) *consumerPass {
	handshake, perHandshake := c.handshake, c.handshakeTimeout
	if handshake == nil {
		handshake = tlsHandshake
	}
	if perHandshake <= 0 {
		perHandshake = handshakeTimeout
	}
	ask := func(address, name string) (*certLeaf, lookState, bool) {
		hctx, cancel := context.WithTimeout(ctx, perHandshake)
		defer cancel()
		cert, err := handshake(hctx, address, name)
		var timeout net.Error
		var notTLS tls.RecordHeaderError
		var unconnected dialError
		switch {
		case err == nil:
			return newCertLeaf(cert), lookDone, false
		case over(ctx):
			return nil, lookCut, false
		case errors.Is(err, syscall.ECONNREFUSED), errors.As(err, &notTLS):
			return nil, lookDone, true
		case errors.As(err, &unconnected), errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
			return nil, lookSilent, false
		}
		return nil, lookDone, false // an alert, a close or a reset: its answer
	}

	result := &consumerPass{
		key: plan.key, at: at, names: map[string]bool{},
		listeners: make(map[netip.AddrPort]listenerLook, len(plan.listeners)),
		targets:   map[CertTarget]*certLeaf{},
	}
	for _, n := range plan.names {
		result.names[n] = true
	}
	if len(plan.listeners) > 0 {
		result.perLook = max(1, maxHandshakes/len(plan.listeners))
	}
	names := plan.names[:min(len(plan.names), result.perLook)]

	var mu sync.Mutex
	var workers sync.WaitGroup
	queue := make(chan netip.AddrPort)
	for range handshakeWorkers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for listener := range queue {
				look := listenerLook{asked: map[string]bool{}}
				seen := map[string]bool{}
				for _, name := range names {
					leaf, state, every := ask(listener.String(), name)
					if look.state, look.every = state, every; state != lookDone || every {
						break
					}
					look.asked[name] = true
					if leaf != nil && !seen[leaf.SHA256] {
						seen[leaf.SHA256] = true
						look.leaves = append(look.leaves, leaf)
					}
				}
				mu.Lock()
				result.listeners[listener] = look
				mu.Unlock()
			}
		}()
	}
	for _, l := range plan.listeners {
		queue <- l
	}
	close(queue)
	workers.Wait()

	for _, t := range plan.targets {
		if leaf, _, _ := ask(t.Address, t.ServerName); leaf != nil {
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

// findConsumers finds who serves leaf, and says why the answer may be incomplete.
// The reason is empty when every local service that could serve it was looked
// at.
func findConsumers(leaf *certLeaf, known map[string]bool, services []localService, skipped map[netip.AddrPort]bool,
	configs map[*tlsProgram]programConfig, pass *consumerPass) ([]consumer, string) {
	reasons := map[string]bool{}
	var out []consumer
	names := leaf.probeNames()
	for _, s := range services {
		config, hasConfig := configs[s.program]
		configured := false
		for _, named := range config.leaves {
			if is, current := leaf.version(named, known); is {
				// The file is what the service will load, not what it has
				// loaded: only an old copy says something about the service.
				c := consumer{service: s.id}
				if !current {
					c.current = &current
				}
				out, configured = append(out, c), true
			}
		}
		if s.far {
			reasons["not_local"] = true
		}
		presented := false
		for _, at := range s.tcp {
			if skipped[at] {
				reasons["limit"] = true
				continue
			}
			if pass == nil {
				reasons["pending"] = true
				continue
			}
			look, asked := pass.listeners[at]
			if !asked {
				reasons["pending"] = true // a listener that appeared after the pass began
				continue
			}
			presented = presented || len(look.leaves) > 0
			serves := false
			for _, shown := range look.leaves {
				if is, current := leaf.version(shown, known); is {
					out = append(out, consumer{service: s.id, port: int(at.Port()), current: &current})
					serves = true
				}
			}
			answered := look.every || serves || slices.ContainsFunc(names, func(n string) bool { return look.asked[n] })
			switch {
			case answered:
			case look.state == lookCut:
				reasons["time_budget"] = true
			// Silence is an answer only from a service whose configuration
			// names every certificate it has.
			case look.state == lookSilent && (!hasConfig || !config.complete):
				reasons["no_answer"] = true
			case look.state == lookSilent:
			case slices.ContainsFunc(names, func(n string) bool { return pass.names[n] }):
				reasons["limit"] = true // more names than one listener is asked for
			case len(names) == 0:
				reasons["no_name"] = true // nothing a client could ask for
			default:
				reasons["pending"] = true // a lineage that appeared after the pass began
			}
		}
		// QUIC cannot be asked. The configuration tells, or the certificate a
		// one-certificate program presents over TCP.
		if s.quic && s.known && !configured && (!hasConfig || !config.complete) && (s.program == nil || !s.program.oneCert || !presented) {
			reasons["config_unknown"] = true
		}
	}
	for _, r := range []string{"pending", "time_budget", "limit", "not_local", "no_answer", "config_unknown", "no_name"} {
		if reasons[r] {
			return mergeConsumers(out), r
		}
	}
	return mergeConsumers(out), ""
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
