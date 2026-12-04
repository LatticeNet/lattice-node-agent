// Package wgrefresh keeps WireGuard peers whose endpoint is a DNS name
// reachable after the name moves. wg-quick resolves an Endpoint hostname once,
// when the interface comes up; a home or edge peer on dynamic DNS that gets a
// new address is unreachable until someone bounces the interface. This loop
// re-resolves each named endpoint and, for a peer whose address changed and
// whose last handshake is stale, updates that one peer with `wg set` without
// touching the interface or any other peer.
package wgrefresh

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultInterval is how often endpoints are re-resolved.
	DefaultInterval = 2 * time.Minute
	// DefaultInterface is the interface the agent refreshes when it exists.
	DefaultInterface = "wg0"
	// StaleHandshake is how old a peer's last handshake must be before its
	// endpoint is touched: a peer that handshook recently is working, and
	// roaming may have moved its endpoint on purpose.
	StaleHandshake = 90 * time.Second
	// EndpointComment names a host:port for the peer it sits in, for a
	// config whose Endpoint line already holds a literal address.
	EndpointComment = "lattice-endpoint:"

	resolveTimeout = 5 * time.Second
	commandTimeout = 10 * time.Second
	maxConfigBytes = 256 << 10
)

// Peer is one peer whose endpoint is a name.
type Peer struct {
	PublicKey string
	Host      string
	Port      string
}

// Runner runs a command and returns its stdout.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Resolver resolves a host name to addresses.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// Refresher re-resolves the named endpoints of one interface.
type Refresher struct {
	Interface  string
	ConfigPath string
	Run        Runner
	Resolve    Resolver
	Now        func() time.Time
	Logf       func(format string, args ...any)
}

var (
	ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_=+.-]{1,15}$`)
	// wgKeyRe is a WireGuard public key: 32 bytes in standard base64.
	wgKeyRe = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`)
)

// New builds a Refresher for iface with the real wg binary and resolver.
func New(iface string) (*Refresher, error) {
	if !ifaceRe.MatchString(iface) {
		return nil, fmt.Errorf("wireguard interface name %q is not valid", iface)
	}
	return &Refresher{
		Interface:  iface,
		ConfigPath: filepath.Join("/etc/wireguard", iface+".conf"),
		Run:        runWG,
		Resolve:    resolveHost,
		Now:        time.Now,
		Logf:       log.Printf,
	}, nil
}

// Available reports whether the loop has anything to do on this host: the
// interface's config file exists and a wg binary is on PATH.
func Available(iface string) bool {
	if !ifaceRe.MatchString(iface) {
		return false
	}
	if _, err := os.Stat(filepath.Join("/etc/wireguard", iface+".conf")); err != nil {
		return false
	}
	_, err := exec.LookPath("wg")
	return err == nil
}

// Loop refreshes at once and then every interval until ctx ends. A failure
// is logged once until it changes or clears.
func (r *Refresher) Loop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	lastErr := ""
	for {
		_, err := r.Once(ctx)
		switch {
		case err != nil && err.Error() != lastErr:
			r.Logf("wireguard endpoint refresh %s: %v", r.Interface, err)
			lastErr = err.Error()
		case err == nil:
			lastErr = ""
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Once runs one refresh and returns the peers it updated.
func (r *Refresher) Once(ctx context.Context) ([]string, error) {
	raw, err := readBounded(r.ConfigPath)
	if err != nil {
		return nil, err
	}
	peers := ParseConfig(raw)
	if len(peers) == 0 {
		return nil, nil
	}
	endpoints, err := r.wgShow(ctx, "endpoints")
	if err != nil {
		return nil, err
	}
	handshakes, err := r.wgShow(ctx, "latest-handshakes")
	if err != nil {
		return nil, err
	}
	now := r.Now()
	var updated []string
	var errs []error
	for _, p := range peers {
		current, known := endpoints[p.PublicKey]
		if !known {
			// The peer is in the file but not on the live interface: not ours
			// to add.
			continue
		}
		if hs, err := strconv.ParseInt(handshakes[p.PublicKey], 10, 64); err == nil && hs > 0 {
			if now.Sub(time.Unix(hs, 0)) <= StaleHandshake {
				continue
			}
		}
		rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		addrs, err := r.Resolve(rctx, p.Host)
		cancel()
		if err != nil || len(addrs) == 0 {
			errs = append(errs, fmt.Errorf("resolve %s: %w", p.Host, errOr(err, "no address")))
			continue
		}
		if endpointHasAddr(current, addrs) {
			continue
		}
		target := net.JoinHostPort(pickAddr(current, addrs).String(), p.Port)
		cctx, cancel := context.WithTimeout(ctx, commandTimeout)
		_, err = r.Run(cctx, "wg", "set", r.Interface, "peer", p.PublicKey, "endpoint", target)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("wg set peer %s: %w", shortKey(p.PublicKey), err))
			continue
		}
		r.Logf("wireguard %s: peer %s endpoint %s moved %s -> %s", r.Interface, shortKey(p.PublicKey), p.Host, orNone(current), target)
		updated = append(updated, p.PublicKey)
	}
	return updated, errors.Join(errs...)
}

// wgShow parses `wg show <iface> <field>`: one "<pubkey>\t<value>" line
// per peer.
func (r *Refresher) wgShow(ctx context.Context, field string) (map[string]string, error) {
	cctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	out, err := r.Run(cctx, "wg", "show", r.Interface, field)
	if err != nil {
		return nil, fmt.Errorf("wg show %s %s: %w", r.Interface, field, err)
	}
	m := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			m[fields[0]] = fields[1]
		}
	}
	return m, nil
}

// ParseConfig returns the peers of a wg-quick config whose endpoint is a
// host name: a "# lattice-endpoint: host:port" comment inside the peer
// section wins; otherwise an Endpoint whose host is not a literal address.
// Peers with literal endpoints are left out: there is nothing to resolve.
func ParseConfig(raw []byte) []Peer {
	var peers []Peer
	var cur *struct{ key, endpoint, comment string }
	flush := func() {
		if cur == nil || cur.key == "" {
			return
		}
		ep := cur.comment
		if ep == "" {
			ep = cur.endpoint
		}
		host, port, err := net.SplitHostPort(ep)
		if err != nil || host == "" || port == "" || !wgKeyRe.MatchString(cur.key) || strings.HasPrefix(host, "-") {
			return
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return
		}
		peers = append(peers, Peer{PublicKey: cur.key, Host: host, Port: port})
	}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "["):
			flush()
			cur = nil
			if strings.EqualFold(line, "[Peer]") {
				cur = &struct{ key, endpoint, comment string }{}
			}
		case cur == nil:
		case strings.HasPrefix(line, "#"):
			if v, ok := strings.CutPrefix(strings.TrimSpace(strings.TrimPrefix(line, "#")), EndpointComment); ok {
				cur.comment = strings.TrimSpace(v)
			}
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			v, _, _ = strings.Cut(v, "#")
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "publickey":
				cur.key = strings.TrimSpace(v)
			case "endpoint":
				cur.endpoint = strings.TrimSpace(v)
			}
		}
	}
	flush()
	return peers
}

// endpointHasAddr reports whether the live endpoint is one of addrs.
func endpointHasAddr(current string, addrs []netip.Addr) bool {
	ap, err := netip.ParseAddrPort(current)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a.Unmap() == ap.Addr().Unmap() {
			return true
		}
	}
	return false
}

// pickAddr prefers an address of the same family as the live endpoint, then
// IPv4, so a v4-only path is not switched to v6 by a new AAAA record.
func pickAddr(current string, addrs []netip.Addr) netip.Addr {
	want4 := true
	if ap, err := netip.ParseAddrPort(current); err == nil {
		want4 = ap.Addr().Unmap().Is4()
	}
	for _, a := range addrs {
		if a.Unmap().Is4() == want4 {
			return a.Unmap()
		}
	}
	return addrs[0].Unmap()
}

func shortKey(k string) string {
	if len(k) > 8 {
		return k[:8] + "..."
	}
	return k
}

func orNone(s string) string {
	if s == "" || s == "(none)" {
		return "(none)"
	}
	return s
}

func errOr(err error, msg string) error {
	if err != nil {
		return err
	}
	return errors.New(msg)
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxConfigBytes {
		return nil, fmt.Errorf("%s is over the %d byte bound", path, maxConfigBytes)
	}
	return raw, nil
}

func resolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func runWG(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed wg binary; interface name, peer keys and endpoints are validated or come from the interface itself
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return out, nil
}
