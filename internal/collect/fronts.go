package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"iter"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/LatticeNet/lattice-sdk/model"
)

// ProxyEdge is a local forwarding relation parsed passively from a reverse
// proxy or port forwarder config (e.g. nginx proxy_pass or realm remote).
type ProxyEdge struct {
	SourceAddr string `json:"source_addr,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	Path       string `json:"path,omitempty"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
	Proto      string `json:"proto,omitempty"` // http | tcp | udp
}

const (
	// maxLinks and maxServices together stay inside the server's 1024 edges.
	maxLinks            = 500
	maxForwardRules     = 200
	maxParsedRules      = maxLinks + maxForwardRules
	maxFrontConfigBytes = 1 << 20
)

// Bound the cross-product while parsing, before a large site can allocate
// more rules than the batch can carry.
type proxyRules struct {
	edges []ProxyEdge
	seen  map[ProxyEdge]bool
}

func (r *proxyRules) add(e ProxyEdge) {
	if len(r.edges) >= maxParsedRules || r.seen[e] {
		return
	}
	if r.seen == nil {
		r.seen = make(map[ProxyEdge]bool)
	}
	// A short host may be a substring of a large URL or directive. Do not
	// keep the rest of that config alive while scanning the next file.
	e.TargetHost = strings.Clone(e.TargetHost)
	e.ServerName = strings.Clone(e.ServerName)
	e.SourceAddr = strings.Clone(e.SourceAddr)
	r.seen[e] = true
	r.edges = append(r.edges, e)
}

func (r *proxyRules) sorted() []ProxyEdge {
	sort.Slice(r.edges, func(i, j int) bool {
		a, b := r.edges[i], r.edges[j]
		if a.SourceAddr != b.SourceAddr {
			return a.SourceAddr < b.SourceAddr
		}
		if a.ServerName != b.ServerName {
			return a.ServerName < b.ServerName
		}
		if a.TargetHost != b.TargetHost {
			return a.TargetHost < b.TargetHost
		}
		if a.TargetPort != b.TargetPort {
			return a.TargetPort < b.TargetPort
		}
		return a.Proto < b.Proto
	})
	return r.edges
}

// No paths, regexp captures, variables or URL components are host names.
func structuralHost(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	if strings.Contains(s, ":") {
		a, err := netip.ParseAddr(s)
		return err == nil && a.Zone() == ""
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-*", c)) {
			return false
		}
	}
	return true
}

func splitHostPortDefault(raw string, defaultPort int) (string, int, bool) {
	host, port := raw, defaultPort
	if strings.Contains(raw, ":") && !(strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]")) {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return "", 0, false
		}
		host = h
		port, _ = strconv.Atoi(p)
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = raw[1 : len(raw)-1]
	}
	return host, port, port > 0 && port <= 65535 && structuralHost(host)
}

// Only the authority is of interest. In particular, a colon in userinfo,
// a path or a query must never be mistaken for the upstream port.
func proxyAuthority(raw string) string {
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	return raw[strings.LastIndexByte(raw, '@')+1:]
}

func listenAddress(raw string) string {
	raw = truncateString(raw, 256)
	if port, err := strconv.Atoi(strings.TrimPrefix(raw, ":")); err == nil && port > 0 && port <= 65535 {
		return raw
	}
	if _, _, ok := splitHostPortDefault(raw, 0); ok {
		return raw
	}
	return ""
}

var (
	realmListenRe = regexp.MustCompile(`(?i)^listen\s*=\s*"([^"]+)"`)
	realmRemoteRe = regexp.MustCompile(`(?i)^remote\s*=\s*"([^"]+)"`)
)

// ParseRealmForwardEdges parses TOML endpoint blocks into structural rules.
func ParseRealmForwardEdges(raw []byte) []ProxyEdge {
	var rules proxyRules
	var listen string
	for line := range bytes.Lines(raw) {
		line = bytes.TrimSpace(line)
		if m := realmListenRe.FindSubmatch(line); m != nil {
			listen = listenAddress(string(m[1]))
		}
		if m := realmRemoteRe.FindSubmatch(line); m != nil {
			if host, port, ok := splitHostPortDefault(string(m[1]), 0); ok {
				rules.add(ProxyEdge{SourceAddr: listen, TargetHost: host, TargetPort: port, Proto: "tcp"})
			}
			listen = ""
		}
	}
	return rules.sorted()
}

// FrontConfigs reads the configuration of the forwarders on the host. Only
// listen addresses, server names and upstream host:port leave the parsers.
type FrontConfigs struct {
	// Root is put in front of every path. Tests only.
	Root string
}

var (
	nginxConfigGlobs       = []string{"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"}
	realmConfigGlobs       = []string{"/etc/realm/*.toml"}
	caddyConfigGlobs       = []string{"/etc/caddy/Caddyfile", "/etc/caddy/conf.d/*"}
	cloudflaredConfigGlobs = []string{"/etc/cloudflared/config.yml", "/etc/cloudflared/config.yaml", "/root/.cloudflared/config.yml", "/root/.cloudflared/config.yaml"}
)

// Config globs can also match keys, devices or oversized files. Only a
// successfully inspected file counts towards a front's coverage.
func (f FrontConfigs) read(files *hostFiles, globs []string) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		for _, pattern := range globs {
			names, _ := files.glob(pattern)
			for _, name := range names {
				if raw, err := files.read(name, maxFrontConfigBytes); err == nil && !yield(raw) {
					return
				}
			}
		}
	}
}

type forwardRule struct {
	Listen     string `json:"listen"`
	ServerName string `json:"server_name"`
	Target     string `json:"target"`
	Proto      string `json:"proto"`
}

// A stopped front keeps its configured links. A process started by hand
// outside its unit, on the other hand, says nothing about that unit.
func (b *serviceBatch) front(view *hostView, exe string) *serviceRow {
	unit := ""
	for _, p := range view.processes {
		if p.exe == exe && p.owner.kind == ownerUnit {
			unit = p.owner.name
			break
		}
	}
	for i := range b.services {
		s := &b.services[i]
		if s.spec.Supervisor != "systemd" {
			continue
		}
		name := s.entity.Labels["unit"]
		if unit != "" && unit == name || unit == "" && name == exe+".service" && s.spec.Origin != "" && !view.runs(exe) {
			return s
		}
	}
	return nil
}

func (f FrontConfigs) collect(ctx context.Context, b *serviceBatch, view *hostView, containers []containerGroup) {
	files := newHostFiles(ctx, f.Root, nil)
	byPort := map[int]string{}
	add := func(id string, sockets []socket) {
		for _, s := range sockets {
			if s.proto == "tcp" && s.reachableLocally() {
				byPort[s.port] = id
			}
		}
	}
	for _, o := range view.owners(ownerProcess) {
		add(serviceID(b.out.NodeID, "process", o.uid, o.name), view.sockets[o])
	}
	for _, o := range view.owners(ownerUserUnit) {
		add(serviceID(b.out.NodeID, "systemd-user", o.uid, o.name), view.sockets[o])
	}
	for _, o := range view.owners(ownerUnit) {
		add(serviceID(b.out.NodeID, "systemd", o.name), view.sockets[o])
	}
	for _, g := range containers {
		add(g.id, g.published())
		for _, m := range g.members {
			add(g.id, view.sockets[owner{kind: ownerContainer, name: m.ID}])
		}
	}
	for _, front := range []struct {
		exe, rel string
		globs    []string
		parse    func([]byte) []ProxyEdge
	}{
		{"nginx", "proxies_to", nginxConfigGlobs, nil},
		{"realm", "forwards_to", realmConfigGlobs, ParseRealmForwardEdges},
		{"caddy", "proxies_to", caddyConfigGlobs, ParseCaddyProxyEdges},
		{"cloudflared", "proxies_to", cloudflaredConfigGlobs, ParseCloudflaredEdges},
	} {
		s := b.front(view, front.exe)
		if s == nil {
			continue
		}
		configs := f.read(files, front.globs)
		if front.exe == "nginx" {
			// A proxy may name an upstream defined in a later file.
			nginx := slices.Collect(configs)
			upstreams := map[string][]nginxUpstreamTarget{}
			for _, raw := range nginx {
				parseNginxUpstreams(raw, upstreams)
			}
			front.parse = func(raw []byte) []ProxyEdge { return parseNginxProxyEdgesWithUpstreams(raw, upstreams) }
			configs = slices.Values(nginx)
		}
		var rules proxyRules
		for raw := range configs {
			s.entity.Labels["fronts"] = "whole"
			for _, e := range front.parse(raw) {
				rules.add(e)
			}
		}
		b.linkFront(s, front.rel, rules.sorted(), byPort)
	}
}

func (b *serviceBatch) linkFront(s *serviceRow, rel string, rules []ProxyEdge, byPort map[int]string) {
	from := s.entity.ID
	seen := map[ProxyEdge]bool{}
	left := maxFactBytes - len(`{"rules":[]}`)
	for _, e := range rules {
		to := byPort[e.TargetPort]
		port := strconv.Itoa(e.TargetPort)
		if !isLoopbackHost(e.TargetHost) || to == "" {
			if len(s.forwards) >= maxForwardRules {
				continue
			}
			rule := forwardRule{e.SourceAddr, e.ServerName, net.JoinHostPort(e.TargetHost, port), e.Proto}
			raw, _ := json.Marshal(rule) // only strings
			if len(raw)+1 <= left {
				s.forwards = append(s.forwards, rule)
				left -= len(raw) + 1
			}
			continue
		}
		e.TargetHost = "" // localhost, ::1 and 127.0.0.1 give the same edge
		if to == from || seen[e] || len(b.links) >= maxLinks {
			continue
		}
		seen[e] = true
		attrs := map[string]string{"target_port": port}
		if e.ServerName != "" {
			attrs["server_name"] = e.ServerName
		}
		if e.SourceAddr != "" {
			attrs["listen"] = e.SourceAddr
		}
		b.links = append(b.links, model.GraphEdge{From: from, To: to, Rel: rel, Seq: len(b.links) + 1, Attrs: attrs})
	}
}

func isLoopbackHost(host string) bool {
	a, err := netip.ParseAddr(host)
	return strings.EqualFold(host, "localhost") || err == nil && a.IsLoopback()
}

func sanitizeEntitySegment(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// truncateString makes s valid UTF-8 and cuts it to max bytes, in that
// order: JSON writes a byte that is no UTF-8 as a character of three bytes,
// so a text that is cut first arrives longer than it was cut to.
func truncateString(s string, max int) string {
	s = strings.ToValidUTF8(s, "_")
	if max <= 0 || len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}
