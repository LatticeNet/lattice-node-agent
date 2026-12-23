package collect

import (
	"context"
	"fmt"
	"regexp"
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

var (
	nginxServerBlockRe    = regexp.MustCompile(`(?i)^server\s*\{`)
	nginxUpstreamStartRe  = regexp.MustCompile(`(?i)\bupstream\s+([^\s{;]+)\s*\{`)
	nginxUpstreamServerRe = regexp.MustCompile(`(?i)\bserver\s+([^;\s]+)`)
	nginxServerNameRe     = regexp.MustCompile(`(?i)\bserver_name\s+([^;]+);`)
	nginxListenRe         = regexp.MustCompile(`(?i)\blisten\s+([^;]+);`)
	nginxProxyPassRe      = regexp.MustCompile(`(?i)\b(?:proxy_pass|grpc_pass)\s+(https?|grpcs?)://([^/;\s]+)`)
	realmListenRe         = regexp.MustCompile(`(?i)\blisten\s*=\s*"([^"]+)"`)
	realmRemoteRe         = regexp.MustCompile(`(?i)\bremote\s*=\s*"([^"]+)"`)
)

type nginxUpstreamTarget struct {
	Host string
	Port int
}

// parseNginxUpstreams extracts named `upstream <name> { server <host:port>; ... }`
// blocks (single-line or multi-line) into out, ignoring unix sockets and weights.
func parseNginxUpstreams(raw []byte, out map[string][]nginxUpstreamTarget) {
	lines := strings.Split(string(raw), "\n")
	var (
		braceDepth    int
		upstreamName  string
		upstreamDepth = -1
		seen          = map[string]struct{}{}
	)
	for name, list := range out {
		for _, t := range list {
			seen[fmt.Sprintf("%s|%s|%d", name, t.Host, t.Port)] = struct{}{}
		}
	}

	for _, rawLine := range lines {
		line := rawLine
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		scanSeg := ""
		if upstreamName == "" {
			if loc := nginxUpstreamStartRe.FindStringSubmatchIndex(trimmed); len(loc) == 4 {
				upstreamName = trimmed[loc[2]:loc[3]]
				upstreamDepth = braceDepth + 1
				scanSeg = trimmed[loc[1]:]
			}
		} else {
			scanSeg = trimmed
		}
		if upstreamName != "" && scanSeg != "" {
			for _, m := range nginxUpstreamServerRe.FindAllStringSubmatch(scanSeg, -1) {
				targetRaw := strings.TrimSpace(m[1])
				if targetRaw == "" || strings.HasPrefix(strings.ToLower(targetRaw), "unix:") {
					continue
				}
				host, port, ok := splitHostPortDefault(targetRaw, 80)
				if !ok || port <= 0 {
					continue
				}
				key := fmt.Sprintf("%s|%s|%d", upstreamName, host, port)
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				out[upstreamName] = append(out[upstreamName], nginxUpstreamTarget{Host: host, Port: port})
			}
		}
		braceDepth += strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
		if braceDepth < 0 {
			braceDepth = 0
		}
		if upstreamDepth >= 0 && braceDepth < upstreamDepth {
			upstreamName = ""
			upstreamDepth = -1
		}
	}
}

// ParseNginxProxyEdges extracts structural reverse-proxy forwarding edges
// (listen port, server_name, upstream host:port) from an nginx config snippet.
// Location paths, headers, cookies, auth directives, and raw config text are
// intentionally omitted so secret routing paths (such as XHTTP tokens) never
// leave the host.
func ParseNginxProxyEdges(raw []byte) []ProxyEdge {
	upstreams := map[string][]nginxUpstreamTarget{}
	parseNginxUpstreams(raw, upstreams)
	return parseNginxProxyEdgesWithUpstreams(raw, upstreams)
}

func parseNginxProxyEdgesWithUpstreams(raw []byte, upstreams map[string][]nginxUpstreamTarget) []ProxyEdge {
	lines := strings.Split(string(raw), "\n")
	var (
		edges       []ProxyEdge
		serverNames []string
		listenPorts []string
		braceDepth  int
		serverDepth = -1
	)
	seen := map[string]struct{}{}

	for _, rawLine := range lines {
		line := rawLine
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if serverDepth < 0 && nginxServerBlockRe.MatchString(trimmed) {
			serverDepth = braceDepth + 1
			serverNames = nil
			listenPorts = nil
		}
		if m := nginxServerNameRe.FindStringSubmatch(trimmed); len(m) == 2 {
			for _, f := range strings.Fields(m[1]) {
				if f != "_" && f != "" {
					serverNames = append(serverNames, f)
				}
			}
		}
		if m := nginxListenRe.FindStringSubmatch(trimmed); len(m) == 2 {
			toks := strings.Fields(m[1])
			if len(toks) > 0 {
				listenPorts = append(listenPorts, toks[0])
			}
		}
		for _, m := range nginxProxyPassRe.FindAllStringSubmatch(trimmed, -1) {
			if len(m) != 3 {
				continue
			}
			scheme := strings.ToLower(m[1])
			targetRaw := strings.TrimSpace(m[2])
			defaultPort := 80
			if scheme == "https" || scheme == "grpcs" {
				defaultPort = 443
			}
			var targets []nginxUpstreamTarget
			if resolved, ok := upstreams[targetRaw]; ok && len(resolved) > 0 {
				targets = resolved
			} else if host, port, ok := splitHostPortDefault(targetRaw, defaultPort); ok && port > 0 {
				targets = []nginxUpstreamTarget{{Host: host, Port: port}}
			}
			sni := ""
			if len(serverNames) > 0 {
				sni = serverNames[0]
			}
			src := ""
			if len(listenPorts) > 0 {
				src = listenPorts[0]
			}
			for _, tgt := range targets {
				edge := ProxyEdge{
					SourceAddr: src,
					ServerName: sni,
					TargetHost: tgt.Host,
					TargetPort: tgt.Port,
					Proto:      "http",
				}
				key := fmt.Sprintf("%s|%s|%s|%d", edge.SourceAddr, edge.ServerName, edge.TargetHost, edge.TargetPort)
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					edges = append(edges, edge)
				}
			}
		}

		braceDepth += strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
		if braceDepth < 0 {
			braceDepth = 0
		}
		if serverDepth >= 0 && braceDepth < serverDepth {
			serverDepth = -1
			serverNames = nil
			listenPorts = nil
		}
	}
	sortProxyEdges(edges)
	return edges
}

// ParseRealmForwardEdges parses TOML endpoint blocks (`listen = "..."`,
// `remote = "..."`) from a realm configuration file into structural forward edges.
func ParseRealmForwardEdges(raw []byte) []ProxyEdge {
	lines := strings.Split(string(raw), "\n")
	var (
		edges      []ProxyEdge
		lastListen string
	)
	for _, rawLine := range lines {
		line := rawLine
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if m := realmListenRe.FindStringSubmatch(trimmed); len(m) == 2 {
			lastListen = m[1]
		}
		if m := realmRemoteRe.FindStringSubmatch(trimmed); len(m) == 2 {
			host, port, ok := splitHostPortDefault(m[1], 0)
			if ok && port > 0 {
				edges = append(edges, ProxyEdge{
					SourceAddr: lastListen,
					TargetHost: host,
					TargetPort: port,
					Proto:      "tcp",
				})
				lastListen = ""
			}
		}
	}
	sortProxyEdges(edges)
	return edges
}

func sortProxyEdges(edges []ProxyEdge) {
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].SourceAddr != edges[j].SourceAddr {
			return edges[i].SourceAddr < edges[j].SourceAddr
		}
		if edges[i].Path != edges[j].Path {
			return edges[i].Path < edges[j].Path
		}
		if edges[i].TargetHost != edges[j].TargetHost {
			return edges[i].TargetHost < edges[j].TargetHost
		}
		return edges[i].TargetPort < edges[j].TargetPort
	})
}

func splitHostPortDefault(raw string, defaultPort int) (string, int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, false
	}
	if strings.HasPrefix(raw, "[") {
		end := strings.IndexByte(raw, ']')
		if end <= 1 {
			return "", 0, false
		}
		host := raw[1:end]
		rest := raw[end+1:]
		if strings.HasPrefix(rest, ":") {
			p, err := strconv.Atoi(rest[1:])
			if err != nil {
				return "", 0, false
			}
			return host, p, true
		}
		return host, defaultPort, defaultPort > 0
	}
	if idx := strings.LastIndexByte(raw, ':'); idx > 0 {
		p, err := strconv.Atoi(raw[idx+1:])
		if err != nil {
			return "", 0, false
		}
		return raw[:idx], p, true
	}
	return raw, defaultPort, defaultPort > 0
}

// FrontConfigs reads the configuration of the forwarders on the host. Only
// listen addresses, server names and upstream host:port leave the parsers.
type FrontConfigs struct {
	// Root is put in front of every path. Tests only.
	Root string
}

var (
	nginxConfigGlobs = []string{"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"}
	realmConfigGlobs = []string{"/etc/realm/*.toml"}
)

// maxLinks and maxServices together stay inside the server's 1024 edges.
const maxLinks = 500

const maxFrontConfigBytes = 1 << 20

// read returns the files the patterns name. They go through the same opener
// as every file under a configuration directory, because a pattern like
// sites-enabled/* names whatever somebody put there, a key included. A file
// that cannot be read costs its links and nothing else.
func (f FrontConfigs) read(files *hostFiles, globs []string) [][]byte {
	var out [][]byte
	for _, pattern := range globs {
		names, _ := files.glob(pattern)
		for _, name := range names {
			if raw, err := files.read(name, maxFrontConfigBytes); err == nil {
				out = append(out, raw)
			}
		}
	}
	return out
}

// edges links nginx and realm to the local services they forward to. A
// forwarder that is stopped keeps its links, read from the same files, so that
// the server can say what its being down affects.
func (f FrontConfigs) edges(ctx context.Context, nodeID string, view *hostView, units []unitStatus, containers []containerGroup) []model.GraphEdge {
	files := newHostFiles(ctx, f.Root, nil)
	byPort := map[int]string{}
	for _, o := range view.owners(ownerUnit) {
		for _, s := range view.sockets[o] {
			if s.proto == "tcp" && s.reachableLocally() {
				byPort[s.port] = serviceID(nodeID, "systemd", o.name)
			}
		}
	}
	for _, g := range containers {
		sockets := g.published()
		for _, m := range g.members {
			sockets = append(sockets, view.sockets[owner{kind: ownerContainer, name: m.ID}]...)
		}
		for _, s := range sockets {
			if s.proto == "tcp" && s.reachableLocally() {
				byPort[s.port] = g.id
			}
		}
	}

	var out []model.GraphEdge
	seen := map[string]bool{}
	link := func(exe, rel string, found []ProxyEdge) {
		from := ""
		for _, p := range view.processes {
			if p.exe == exe && p.owner.kind == ownerUnit {
				from = serviceID(nodeID, "systemd", p.owner.name)
				break
			}
		}
		// Without a process only the unit's name says what it would run. One
		// started by hand outside its unit is not the unit's doing.
		if from == "" && !view.runs(exe) {
			for _, u := range units {
				if u.name == exe+".service" && u.origin != "" {
					from = serviceID(nodeID, "systemd", u.name)
				}
			}
		}
		if from == "" {
			return
		}
		for _, e := range found {
			to := byPort[e.TargetPort]
			key := fmt.Sprintf("%s|%s|%s|%s|%d", from, to, e.SourceAddr, e.ServerName, e.TargetPort)
			if to == "" || to == from || !isLoopbackHost(e.TargetHost) || seen[key] || len(out) == maxLinks {
				continue
			}
			seen[key] = true
			attrs := map[string]string{"target_port": strconv.Itoa(e.TargetPort)}
			if e.ServerName != "" {
				attrs["server_name"] = truncateString(e.ServerName, 256)
			}
			if e.SourceAddr != "" {
				attrs["listen"] = truncateString(e.SourceAddr, 256)
			}
			out = append(out, model.GraphEdge{From: from, To: to, Rel: rel, Seq: len(out) + 1, Attrs: attrs})
		}
	}

	nginx := f.read(files, nginxConfigGlobs)
	upstreams := map[string][]nginxUpstreamTarget{} // may be defined in another file
	for _, raw := range nginx {
		parseNginxUpstreams(raw, upstreams)
	}
	var nginxEdges, realmEdges []ProxyEdge
	for _, raw := range nginx {
		nginxEdges = append(nginxEdges, parseNginxProxyEdgesWithUpstreams(raw, upstreams)...)
	}
	for _, raw := range f.read(files, realmConfigGlobs) {
		realmEdges = append(realmEdges, ParseRealmForwardEdges(raw)...)
	}
	sortProxyEdges(nginxEdges)
	sortProxyEdges(realmEdges)
	link("nginx", "proxies_to", nginxEdges)
	link("realm", "forwards_to", realmEdges)
	return out
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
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
