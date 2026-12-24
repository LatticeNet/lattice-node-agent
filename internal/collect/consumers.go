package collect

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

// A link from a service to a certificate says that a handshake showed the
// use. That there is none says nothing: no host can show that nobody uses a
// certificate, a use over QUIC alone is not seen, and this collector does
// not try.

const (
	handshakeTimeout = 2 * time.Second
	passBudget       = 20 * time.Second
	maxListeners     = 64
	// maxAsks is how many handshakes one address gets in one pass, the
	// operator's targets at that address included.
	maxAsks = 8
	// handshakeWorkers is how many addresses are asked at the same time.
	// Each of them still sees one connection at a time.
	handshakeWorkers = 4
	// poolPorts is the number of loopback ports above which a service is a
	// proxy pool, which is not asked port by port.
	poolPorts = 16
)

// consumer is one service that was seen to use a lineage.
type consumer struct {
	lineage int // index into the scan's lineages
	service string
	port    int
	current *bool // nil when the answer is older than the lineage's file
}

// listener is one TCP address to ask, and the one service that owns it.
type listener struct {
	at      netip.AddrPort
	service string // the id the units and containers collectors give it
	pid     int    // its first process; another one means it was restarted
}

// listeners lists the TCP sockets of this host that may be asked, each under
// the address a local client reaches it at. An address that more than one
// service answers at is left out: the answer could not be credited.
func (c *CertCollector) listeners(nodeID string, view *hostView, containers []DockerContainerSummary) []listener {
	local := c.localAddrs()
	type claim struct {
		listener
		exact bool // bound to this very address, not to all of them
	}
	claims := map[netip.AddrPort][]claim{}
	add := func(id string, o owner, sockets []socket) {
		first := view.first[o]
		// sshd logs every connection that is not SSH, and SSH Guard reads
		// that log. A connection to a socket a systemd manager holds starts
		// the service that waits behind it.
		if first.exe == "sshd" || first.exe == "systemd" {
			return
		}
		loopback := 0
		for _, s := range sockets {
			if a, err := netip.ParseAddr(s.addr); err == nil && a.IsLoopback() && s.proto == "tcp" {
				loopback++
			}
		}
		for _, s := range sockets {
			if s.proto != "tcp" {
				continue
			}
			addr, exact := netip.AddrFrom4([4]byte{127, 0, 0, 1}), false
			parsed, err := netip.ParseAddr(s.addr)
			parsed = parsed.Unmap() // as a target at the same address is written
			switch {
			case s.addr == "*" || s.addr == "" || (err == nil && parsed == netip.IPv4Unspecified()):
			case err == nil && parsed == netip.IPv6Unspecified():
				addr = netip.IPv6Loopback()
			// ss prints a link-local address without its interface, and an
			// address the host has lost would be dialled across the network.
			case err != nil || parsed.IsLinkLocalUnicast() || (!parsed.IsLoopback() && !local[parsed]):
				continue
			case parsed.IsLoopback() && loopback > poolPorts:
				continue
			default:
				addr, exact = parsed, true
			}
			at := netip.AddrPortFrom(addr, uint16(s.port)) // #nosec G115 -- a port number ss or Docker printed
			claims[at] = append(claims[at], claim{listener{at: at, service: id, pid: first.pid}, exact})
			if view.disputed[s] { // somebody else holds this socket too
				claims[at] = append(claims[at], claim{listener{at: at}, exact})
			}
		}
	}
	for _, o := range view.owners(ownerUnit) {
		add(serviceID(nodeID, "systemd", o.name), o, view.sockets[o])
	}
	for _, o := range view.owners(ownerUserUnit) {
		add(serviceID(nodeID, "systemd-user", o.uid, o.name), o, view.sockets[o])
	}
	for _, o := range view.owners(ownerProcess) {
		add(serviceID(nodeID, "process", o.uid, o.name), o, view.sockets[o])
	}
	listed := map[string]bool{}
	for _, g := range groupContainers(nodeID, containers) {
		for _, m := range g.members {
			o := owner{kind: ownerContainer, name: m.ID}
			listed[m.ID] = true
			sockets := slices.Clone(view.sockets[o])
			for _, p := range m.Ports {
				if p.PublicPort > 0 {
					sockets = append(sockets, socket{proto: p.Type, addr: p.IP, port: p.PublicPort})
				}
			}
			add(g.id, o, sockets)
		}
	}
	for _, o := range view.owners(ownerContainer) {
		if !listed[o.name] {
			add(serviceID(nodeID, "container", truncateString(o.name, 12)), o, view.sockets[o])
		}
	}

	var out []listener
	for _, all := range claims {
		// A socket bound to the address itself gets the connection before
		// one that is bound to every address.
		if exact := slices.DeleteFunc(slices.Clone(all), func(c claim) bool { return !c.exact }); len(exact) > 0 {
			all = exact
		}
		if !slices.ContainsFunc(all, func(c claim) bool { return c.service != all[0].service }) {
			out = append(out, all[0].listener)
		}
	}
	slices.SortFunc(out, func(a, b listener) int {
		return cmp.Or(cmp.Compare(a.at.Port(), b.at.Port()), a.at.Addr().Compare(b.at.Addr()))
	})
	return out[:min(len(out), maxListeners)]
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

// handshakeFunc asks one address for the certificate it presents for a name.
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

// passPlan is what a pass is to do: which names to ask each address for, at
// most maxAsks of them.
type passPlan struct {
	key    string
	asks   map[string][]string // by address
	owners map[string]string   // the service that owns an address, where one does
	files  map[string]bool     // the fingerprints of the lineages' files
}

// ask adds a name to what an address is asked for, while there is room.
func (p *passPlan) ask(address, name string) {
	if names := p.asks[address]; len(names) < maxAsks && !slices.Contains(names, name) {
		p.asks[address] = append(names, name)
	}
}

// consumerPass is what the addresses presented during one round of
// handshakes. It is not changed after the pass hands it over, and it is all
// that is known until the next pass replaces it.
type consumerPass struct {
	key       string
	started   time.Time // scheduling stays relative to the start of the pass
	at        time.Time // upper end of the observation window
	withinSec int
	owners    map[string]string
	files     map[string]bool                 // what the lineages' files were when it began
	leaves    map[string]map[string]*certLeaf // by address and name
}

// runPass asks every address for its names, one connection per address at a
// time. It stops asking an address that stays silent, cannot be reached or
// shows that it does not speak TLS, and it never asks twice.
func (c *CertCollector) runPass(ctx context.Context, plan passPlan, at time.Time) *consumerPass {
	handshake, perHandshake := c.handshake, c.handshakeTimeout
	if handshake == nil {
		handshake = tlsHandshake
	}
	if perHandshake <= 0 {
		perHandshake = handshakeTimeout
	}
	started := time.Now()
	result := &consumerPass{key: plan.key, started: at, owners: plan.owners, files: plan.files, leaves: make(map[string]map[string]*certLeaf, len(plan.asks))}
	var mu sync.Mutex
	var workers sync.WaitGroup
	queue := make(chan string)
	for range handshakeWorkers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for address := range queue {
				leaves := map[string]*certLeaf{}
				for _, name := range plan.asks[address] {
					if ctx.Err() != nil {
						break // the pass is over; nobody else is asked
					}
					hctx, cancel := context.WithTimeout(ctx, perHandshake)
					cert, err := handshake(hctx, address, name)
					cancel()
					var notTLS tls.RecordHeaderError
					var network net.Error
					var op *net.OpError
					if err == nil {
						if leaf := newCertLeaf(cert); leaf != nil {
							leaves[name] = leaf
						}
						continue
					}
					// An alert or a close may be about this name only. The
					// rest would get the same from every other name.
					if ctx.Err() != nil || errors.As(err, &notTLS) || errors.Is(err, context.DeadlineExceeded) ||
						(errors.As(err, &network) && network.Timeout()) || (errors.As(err, &op) && op.Op == "dial") {
						break
					}
				}
				mu.Lock()
				result.leaves[address] = leaves
				mu.Unlock()
			}
		}()
	}
	addresses := make([]string, 0, len(plan.asks))
	for address := range plan.asks {
		addresses = append(addresses, address)
	}
	slices.Sort(addresses)
	for _, address := range addresses {
		queue <- address
	}
	close(queue)
	workers.Wait()
	elapsed := time.Since(started)
	result.at = at.Add(elapsed).UTC()
	result.withinSec = 1 + int(elapsed/time.Second)
	return result
}

// handshakeConsumers credits what the addresses presented to the services
// that own them, now as when they were asked. A certificate that may be an
// earlier issue of more than one lineage is credited to none. One from before
// a lineage's file changed shows the use and not whether the service has the
// new file.
func handshakeConsumers(pass *consumerPass, listeners []listener, lineages []lineage) []consumer {
	if pass == nil {
		return nil
	}
	files := map[string]bool{}
	for _, l := range lineages {
		if l.leaf != nil {
			files[l.leaf.SHA256] = true
		}
	}
	var out []consumer
	for _, at := range listeners {
		if pass.owners[at.at.String()] != at.service {
			continue // another service took the address since; the next pass asks it
		}
		for _, shown := range pass.leaves[at.at.String()] {
			use := consumer{service: at.service, port: int(at.at.Port())}
			var earlier []int
			for i, l := range lineages {
				if l.leaf == nil {
					continue
				}
				switch is, current := l.leaf.version(shown, files); {
				case current:
					use.lineage, use.current = i, &current
					out = append(out, use)
				case is:
					earlier = append(earlier, i)
				}
			}
			if len(earlier) == 1 {
				if use.lineage, use.current = earlier[0], nil; pass.files[lineages[earlier[0]].leaf.SHA256] {
					use.current = new(bool)
				}
				out = append(out, use)
			}
		}
	}
	return out
}

// mergeConsumers keeps one entry per lineage, service and port. The current
// certificate says more than an earlier issue.
func mergeConsumers(all []consumer) []consumer {
	slices.SortStableFunc(all, func(a, b consumer) int {
		return cmp.Or(cmp.Compare(a.lineage, b.lineage), cmp.Compare(a.service, b.service), cmp.Compare(a.port, b.port))
	})
	var out []consumer
	for _, c := range all {
		last := len(out) - 1
		switch {
		case last < 0 || out[last].lineage != c.lineage || out[last].service != c.service || out[last].port != c.port:
			out = append(out, c)
		case c.current != nil && *c.current:
			out[last] = c
		}
	}
	return out
}

func (c consumer) attrs() map[string]string {
	attrs := map[string]string{"how": "handshake", "port": strconv.Itoa(c.port)}
	if c.current != nil {
		attrs["current"] = strconv.FormatBool(*c.current)
	}
	return attrs
}
