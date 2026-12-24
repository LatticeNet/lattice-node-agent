package collect

import (
	"bytes"
	"iter"
	"slices"
	"strings"
)

// Delimit directives outside quotes so a header value cannot introduce a
// directive. Several directives can share a line or a single server block.
func nginxDirectives(raw []byte) iter.Seq2[string, byte] {
	return func(yield func(string, byte) bool) {
		start := 0
		var quote byte
		var prefix strings.Builder
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if c == '\\' {
				i++
				continue
			}
			if quote != 0 {
				if c == quote {
					quote = 0
				}
				continue
			}
			switch c {
			case '\'', '"':
				quote = c
			case '#':
				if i != 0 && strings.IndexByte(" \t\r\n;{}", raw[i-1]) < 0 {
					continue
				}
				if prior := bytes.TrimSpace(raw[start:i]); len(prior) > 0 {
					prefix.Write(prior)
					prefix.WriteByte(' ')
				}
				for i < len(raw) && raw[i] != '\n' {
					i++
				}
				start = min(i+1, len(raw))
			case '{', '}', ';':
				if !yield(strings.TrimSpace(prefix.String()+string(raw[start:i])), c) {
					return
				}
				prefix.Reset()
				start = i + 1
			}
		}
		if quote != 0 || prefix.Len() != 0 || len(bytes.TrimSpace(raw[start:])) != 0 {
			yield("", 0)
		}
	}
}

type nginxUpstreamTarget struct {
	Host string
	Port int
}

func parseNginxUpstreams(raw []byte, out map[string][]nginxUpstreamTarget) bool {
	complete := true
	var name string
	count := 0
	for _, list := range out {
		count += len(list)
	}
	for directive, end := range nginxDirectives(raw) {
		if count >= maxParsedRules {
			return false
		}
		if end == '}' {
			name = ""
			continue
		}
		key, arg := firstField(directive)
		value, _ := firstField(arg)
		if end == '{' && key == "upstream" {
			if !structuralHost(value) {
				complete = false
				continue
			}
			name = strings.Clone(value)
		}
		if name != "" && key == "server" && end == ';' {
			host, port, ok := splitHostPortDefault(value, 80)
			if strings.HasPrefix(value, "unix:") {
				host, port, ok = "unix", 0, true
			}
			if !ok {
				complete = false
				host, port = "?", 0
			}
			t := nginxUpstreamTarget{strings.Clone(host), port}
			if !slices.Contains(out[name], t) {
				out[name] = append(out[name], t)
				count++
			}
		}
	}
	return complete && count < maxParsedRules
}

func firstField(s string) (string, string) {
	if i := strings.IndexAny(s, " \t\r\n"); i >= 0 {
		return s[:i], strings.TrimSpace(s[i:])
	}
	return s, ""
}

// ParseNginxProxyEdges extracts only listeners, server names and targets.
func ParseNginxProxyEdges(raw []byte) []ProxyEdge {
	upstreams := map[string][]nginxUpstreamTarget{}
	parseNginxUpstreams(raw, upstreams)
	edges, _ := parseNginxProxyEdgesWithUpstreams(raw, upstreams)
	return edges
}

func nginxKnownInclude(path string) bool {
	path = strings.TrimPrefix(strings.Trim(path, `"'`), "/etc/nginx/")
	switch path {
	case "conf.d/*.conf", "sites-enabled/*", "mime.types", "fastcgi_params", "scgi_params", "uwsgi_params", "proxy_params", "modules-enabled/*.conf", "/etc/letsencrypt/options-ssl-nginx.conf":
		return true
	}
	return false
}

func nginxTargets(arg string, upstreams map[string][]nginxUpstreamTarget) []nginxUpstreamTarget {
	if strings.Contains(arg, "$") {
		return nil
	}
	port := 80
	arg = strings.Trim(arg, `"'`)
	scheme, target, ok := strings.Cut(arg, "://")
	if !ok {
		target = arg
	} else {
		switch scheme {
		case "https", "grpcs":
			port = 443
		case "http", "grpc":
		default:
			return nil
		}
	}
	if strings.HasPrefix(target, "unix:") {
		return []nginxUpstreamTarget{{"unix", 0}}
	}
	if !ok {
		return nil
	}
	target = proxyAuthority(target)
	if group := upstreams[target]; len(group) > 0 {
		return group
	}
	if h, p, ok := splitHostPortDefault(target, port); ok {
		return []nginxUpstreamTarget{{h, p}}
	}
	return nil
}

func parseNginxProxyEdgesWithUpstreams(raw []byte, upstreams map[string][]nginxUpstreamTarget) ([]ProxyEdge, bool) {
	var rules proxyRules
	var names, listens []string
	var targets []nginxUpstreamTarget
	depth, server := 0, 0
	complete := true
	for directive, end := range nginxDirectives(raw) {
		key, args := firstField(directive)
		if end == 0 || key == "include" && !nginxKnownInclude(args) || key == "stream" || strings.HasSuffix(key, "_by_lua_block") {
			complete = false
		}
		switch end {
		case '{':
			depth++
			if directive == "server" && server == 0 {
				server = depth
			}
		case '}':
			depth--
			if depth < 0 || directive != "" {
				complete = false
			}
			if server == 0 || depth >= server {
				continue
			}
			// A listen or name can follow the last location in a block.
			if len(names) == 0 {
				names = append(names, "")
			}
			if len(listens) == 0 {
				listens = append(listens, "")
			}
			if len(targets) == 0 {
				targets = append(targets, nginxUpstreamTarget{})
			}
			for _, target := range targets {
				for _, listen := range listens {
					for _, name := range names {
						rules.add(ProxyEdge{SourceAddr: listen, ServerName: name, TargetHost: target.Host, TargetPort: target.Port, Proto: "http"})
						if len(rules.edges) == maxParsedRules {
							return rules.sorted(), false
						}
					}
				}
			}
			server, names, listens, targets = 0, nil, nil, nil
		case ';':
			if server == 0 {
				if key == "listen" || key == "server_name" || strings.HasSuffix(key, "_pass") {
					complete = false
				}
				continue
			}
			switch key {
			case "server_name":
				for field := range strings.FieldsSeq(args) {
					if len(names) >= maxParsedRules {
						complete = false
						break
					}
					field = strings.Trim(field, `"'`)
					name := truncateString(field, 256)
					switch {
					case strings.HasPrefix(name, "~"):
						name = "~"
					case name == "_" || name == "":
						name = ""
					case !structuralHost(name):
						complete = false
						continue
					case name != field:
						complete = false
					}
					if !slices.Contains(names, name) {
						names = append(names, name)
					}
				}
			case "listen":
				if len(listens) >= maxParsedRules {
					complete = false
					continue
				}
				var addr string
				for field := range strings.FieldsSeq(args) {
					field = strings.Trim(field, `"'`)
					addr = listenAddress(field)
					if addr == "" && strings.ContainsAny(field, ".:") && structuralHost(strings.Trim(field, "[]")) && len(field) <= 256 {
						addr = field // a bare address listens on nginx's default port
					}
					if addr != "" {
						if addr != field {
							complete = false
						}
						if !slices.Contains(listens, addr) {
							listens = append(listens, addr)
						}
						break
					}
				}
				if addr == "" {
					complete = false
				}
			case "proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass":
				var group []nginxUpstreamTarget
				if key == "proxy_pass" || key == "grpc_pass" {
					group = nginxTargets(args, upstreams)
				}
				if len(group) == 0 {
					complete = false
					group = []nginxUpstreamTarget{{"?", 0}}
				}
				if len(group)+len(targets) >= maxParsedRules {
					complete = false
				}
				targets = append(targets, group[:min(len(group), maxParsedRules-len(targets))]...)
			}
		}
	}
	return rules.sorted(), complete && depth == 0
}
