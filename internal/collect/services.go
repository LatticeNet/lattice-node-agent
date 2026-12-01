package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// ProcessInfo is the safe process identity read from /proc/<pid> without ever
// reading /proc/<pid>/environ or /proc/<pid>/cmdline (where tokens/secrets live).
type ProcessInfo struct {
	PID  int
	Comm string
	Exe  string
}

// ServiceSnapshot is one discovered workload combining socket listener evidence
// with safe process identity (comm/exe) and optional systemd unit status.
type ServiceSnapshot struct {
	ID        string      `json:"id"`
	Kind      string      `json:"kind"` // nginx | xray | sing-box | realm | dnsproxy | caddy | forgejo | bark | frps | docker | custom
	Process   string      `json:"process"`
	Exe       string      `json:"exe,omitempty"`
	Unit      string      `json:"unit,omitempty"`
	State     string      `json:"state"` // active | listening | unknown
	Ports     []string    `json:"ports,omitempty"`
	Upstreams []ProxyEdge `json:"upstreams,omitempty"`
}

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

// knownProcessKind maps normalized executable basenames to canonical service
// kinds. Unknown daemons fall back to "service" so non-standard workloads stay
// first-class without changing code.
func classifyServiceKind(proc, exe string) string {
	base := strings.ToLower(strings.TrimSpace(proc))
	if exe != "" {
		if b := strings.ToLower(filepath.Base(exe)); b != "" {
			base = b
		}
	}
	base = strings.TrimSuffix(base, " (deleted)")
	switch {
	case base == "nginx":
		return "nginx"
	case base == "caddy":
		return "caddy"
	case base == "xray":
		return "xray"
	case base == "sing-box":
		return "sing-box"
	case base == "realm":
		return "realm"
	case base == "dnsproxy":
		return "dnsproxy"
	case base == "coredns":
		return "coredns"
	case base == "unbound":
		return "unbound"
	case base == "forgejo" || base == "gitea":
		return "forgejo"
	case base == "bark-server":
		return "bark"
	case base == "frps" || base == "frpc":
		return "frp"
	case base == "knockd":
		return "knockd"
	case base == "tailscaled":
		return "tailscale"
	case base == "docker-proxy" || base == "dockerd":
		return "docker"
	case strings.HasPrefix(base, "lattice-"):
		return base
	default:
		return "service"
	}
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

// ServiceCollector performs low-intrusion, read-only workload discovery (Design
// 33 + Design 34): correlates shared `ss -tunlpmH` listeners with safe /proc
// identity (comm + exe only, never cmdline/environ) and passive nginx/realm
// config parsers, emitting node-scoped Entities, Edges, and Facts into a
// model.FactBatch.
type ServiceCollector struct {
	SSBinary        string
	NginxConfigGlob []string // optional globs, default /etc/nginx/sites-enabled/* and /etc/nginx/conf.d/*.conf
	RealmConfigGlob []string // optional globs, default /etc/realm/*.toml
	ReadProc        func(pid int) ProcessInfo
	ReadFile        func(string) ([]byte, error)
	Glob            func(string) ([]string, error)
	Interval        time.Duration
	FactTTL         time.Duration
}

func (c ServiceCollector) Name() string { return "services" }

func (c ServiceCollector) Cadence() time.Duration {
	if c.Interval > 0 {
		return c.Interval
	}
	return 60 * time.Second
}

func (c ServiceCollector) TTL() time.Duration {
	if c.FactTTL > 0 {
		return c.FactTTL
	}
	return 300 * time.Second
}

func defaultReadProc(pid int) ProcessInfo {
	info := ProcessInfo{PID: pid}
	if pid <= 0 {
		return info
	}
	if comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
		info.Comm = strings.TrimSpace(string(comm))
	}
	if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		info.Exe = strings.TrimSpace(exe)
	}
	return info
}

func (c ServiceCollector) Collect(ctx context.Context, nodeID string, at time.Time, cache *CommandCache) (model.FactBatch, error) {
	bin := strings.TrimSpace(c.SSBinary)
	if bin == "" {
		bin = "ss"
	}
	out, err := cache.Run(ctx, bin, "-tunlpmH")
	if err != nil {
		return model.FactBatch{}, fmt.Errorf("run %s -tunlpmH: %w", bin, err)
	}
	sockets, err := ParseSSSocketMem(out)
	if err != nil {
		return model.FactBatch{}, err
	}

	readProc := c.ReadProc
	if readProc == nil {
		readProc = defaultReadProc
	}
	readFile := c.ReadFile
	if readFile == nil {
		readFile = os.ReadFile
	}
	globFn := c.Glob
	if globFn == nil {
		globFn = filepath.Glob
	}

	// Group listeners by normalized service identity (kind + process) and keep
	// a local loopback-port lookup table for linking nginx/realm upstreams.
	type svcAgg struct {
		kind    string
		process string
		exe     string
		ports   []string
	}
	byService := map[string]*svcAgg{}
	localPortOwner := map[int]string{} // local port -> service entity ID

	for _, s := range sockets {
		if s.Process == "" {
			continue
		}
		pinfo := readProc(s.PID)
		procName := s.Process
		if pinfo.Comm != "" {
			procName = pinfo.Comm
		}
		kind := classifyServiceKind(procName, pinfo.Exe)
		svcKey := sanitizeEntitySegment(procName)
		entityID := truncateString(fmt.Sprintf("service:%s/%s", nodeID, svcKey), 192)

		agg := byService[entityID]
		if agg == nil {
			agg = &svcAgg{kind: kind, process: procName, exe: pinfo.Exe}
			byService[entityID] = agg
		}
		portDesc := fmt.Sprintf("%s/%s:%d", s.Proto, s.Address, s.Port)
		agg.ports = append(agg.ports, portDesc)

		if isLocalBind(s.Address) {
			localPortOwner[s.Port] = entityID
		}
	}

	// Passive config edge discovery for nginx and realm (bounded reads, max 1 MiB/file).
	nginxGlobs := c.NginxConfigGlob
	if len(nginxGlobs) == 0 {
		nginxGlobs = []string{"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"}
	}
	realmGlobs := c.RealmConfigGlob
	if len(realmGlobs) == 0 {
		realmGlobs = []string{"/etc/realm/*.toml"}
	}

	var nginxEdges, realmEdges []ProxyEdge
	var nginxFiles [][]byte
	seenNginxFile := map[string]struct{}{}
	nginxUpstreams := map[string][]nginxUpstreamTarget{}
	for _, pat := range nginxGlobs {
		files, _ := globFn(pat)
		sort.Strings(files)
		for _, f := range files {
			if _, dup := seenNginxFile[f]; dup {
				continue
			}
			seenNginxFile[f] = struct{}{}
			raw, rerr := readFile(f)
			if rerr != nil || len(raw) > 1<<20 {
				continue
			}
			parseNginxUpstreams(raw, nginxUpstreams)
			nginxFiles = append(nginxFiles, raw)
		}
	}
	for _, raw := range nginxFiles {
		nginxEdges = append(nginxEdges, parseNginxProxyEdgesWithUpstreams(raw, nginxUpstreams)...)
	}
	sortProxyEdges(nginxEdges)
	for _, pat := range realmGlobs {
		files, _ := globFn(pat)
		sort.Strings(files)
		for _, f := range files {
			raw, rerr := readFile(f)
			if rerr != nil || len(raw) > 1<<20 {
				continue
			}
			realmEdges = append(realmEdges, ParseRealmForwardEdges(raw)...)
		}
	}

	ttlSec := int(c.TTL().Seconds())
	nodeEntityID := "node:" + nodeID

	serviceIDs := make([]string, 0, len(byService))
	for id := range byService {
		serviceIDs = append(serviceIDs, id)
	}
	sort.Strings(serviceIDs)

	entities := make([]model.GraphEntity, 0, len(serviceIDs))
	edges := make([]model.GraphEdge, 0, len(serviceIDs)+len(nginxEdges))
	facts := make([]model.GraphFact, 0, len(serviceIDs))

	for _, id := range serviceIDs {
		agg := byService[id]
		sort.Strings(agg.ports)
		labels := map[string]string{
			"service_kind": agg.kind,
			"process":      agg.process,
		}
		if agg.exe != "" {
			labels["exe_base"] = filepath.Base(agg.exe)
		}
		entities = append(entities, model.GraphEntity{
			ID:     id,
			Kind:   "service",
			Name:   truncateString(agg.process, 192),
			Labels: labels,
		})
		edges = append(edges, model.GraphEdge{
			From: id,
			To:   nodeEntityID,
			Rel:  "runs_on",
		})
		stateVal, err := json.Marshal(struct {
			State string   `json:"state"`
			Kind  string   `json:"kind"`
			Ports []string `json:"ports"`
		}{
			State: "listening",
			Kind:  agg.kind,
			Ports: agg.ports,
		})
		if err != nil {
			return model.FactBatch{}, err
		}
		facts = append(facts, model.GraphFact{
			Entity: id,
			Key:    "service.state",
			Value:  stateVal,
			TTLSec: ttlSec,
		})
	}

	// Link nginx -> local backend services (e.g. nginx:80/8880 -> xray:18080/18082 or docker:8008).
	// Intentionally omits location paths so XHTTP secret paths never enter graph.db.
	nginxID := truncateString(fmt.Sprintf("service:%s/nginx", nodeID), 192)
	if _, hasNginx := byService[nginxID]; hasNginx {
		seenEdge := map[string]struct{}{}
		seq := 0
		for _, pe := range nginxEdges {
			if !isLoopbackHost(pe.TargetHost) {
				continue
			}
			targetID, ok := localPortOwner[pe.TargetPort]
			if !ok || targetID == nginxID {
				continue
			}
			key := fmt.Sprintf("%s|%s|%s|%s|%d", nginxID, targetID, pe.SourceAddr, pe.ServerName, pe.TargetPort)
			if _, dup := seenEdge[key]; dup {
				continue
			}
			seenEdge[key] = struct{}{}
			seq++
			attrs := map[string]string{
				"target_port": strconv.Itoa(pe.TargetPort),
			}
			if pe.ServerName != "" {
				attrs["server_name"] = truncateString(pe.ServerName, 256)
			}
			if pe.SourceAddr != "" {
				attrs["listen"] = truncateString(pe.SourceAddr, 256)
			}
			edges = append(edges, model.GraphEdge{
				From:  nginxID,
				To:    targetID,
				Rel:   "proxies_to",
				Seq:   seq,
				Attrs: attrs,
			})
		}
	}

	// Link realm -> local backend services if forwarding locally; remote targets
	// stay on the service's observed metadata without breaking node isolation.
	realmID := fmt.Sprintf("service:%s/realm", nodeID)
	if _, hasRealm := byService[realmID]; hasRealm && len(realmEdges) > 0 {
		for seq, re := range realmEdges {
			if !isLoopbackHost(re.TargetHost) {
				continue
			}
			targetID, ok := localPortOwner[re.TargetPort]
			if !ok || targetID == realmID {
				continue
			}
			edges = append(edges, model.GraphEdge{
				From: realmID,
				To:   targetID,
				Rel:  "forwards_to",
				Seq:  seq + 1,
				Attrs: map[string]string{
					"target_port": strconv.Itoa(re.TargetPort),
					"listen":      re.SourceAddr,
				},
			})
		}
	}

	return model.FactBatch{
		NodeID:     nodeID,
		Collector:  c.Name(),
		Schema:     model.GraphSchemaV1,
		ObservedAt: at.UTC(),
		TTLSec:     ttlSec,
		Entities:   entities,
		Edges:      edges,
		Facts:      facts,
	}, nil
}

func isLocalBind(addr string) bool {
	return addr == "127.0.0.1" || addr == "::1" || addr == "0.0.0.0" || addr == "*" || addr == "::"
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

func truncateString(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max]
}
