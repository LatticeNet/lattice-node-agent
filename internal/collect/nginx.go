package collect

import (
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
				for i < len(raw) && raw[i] != '\n' {
					i++
				}
				start = i + 1
			case '{', '}', ';':
				if !yield(strings.TrimSpace(string(raw[start:i])), c) {
					return
				}
				start = i + 1
			}
		}
	}
}

type nginxUpstreamTarget struct {
	Host string
	Port int
}

func parseNginxUpstreams(raw []byte, out map[string][]nginxUpstreamTarget) {
	var name string
	count := 0
	for _, list := range out {
		count += len(list)
	}
	for directive, end := range nginxDirectives(raw) {
		if count >= maxParsedRules {
			return
		}
		if end == '}' {
			name = ""
			continue
		}
		key, arg := firstField(directive)
		value, _ := firstField(arg)
		if end == '{' && key == "upstream" && structuralHost(value) {
			name = value
		}
		if name != "" && key == "server" && end == ';' {
			host, port, ok := splitHostPortDefault(value, 80)
			t := nginxUpstreamTarget{host, port}
			if ok && !slices.Contains(out[name], t) {
				out[name] = append(out[name], t)
				count++
			}
		}
	}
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
	return parseNginxProxyEdgesWithUpstreams(raw, upstreams)
}

func parseNginxProxyEdgesWithUpstreams(raw []byte, upstreams map[string][]nginxUpstreamTarget) []ProxyEdge {
	var rules proxyRules
	var names, listens []string
	var targets []nginxUpstreamTarget
	depth := 0
	for directive, end := range nginxDirectives(raw) {
		if depth == 0 {
			if end == '{' && directive == "server" {
				depth = 1
			}
			continue
		}
		switch end {
		case '{':
			depth++
		case '}':
			depth--
			if depth != 0 {
				continue
			}
			// A listen or name can follow the last location in a block.
			if len(names) == 0 {
				names = append(names, "")
			}
			if len(listens) == 0 {
				listens = append(listens, "")
			}
			for _, target := range targets {
				for _, listen := range listens {
					for _, name := range names {
						rules.add(ProxyEdge{SourceAddr: listen, ServerName: name, TargetHost: target.Host, TargetPort: target.Port, Proto: "http"})
						if len(rules.edges) == maxParsedRules {
							return rules.sorted()
						}
					}
				}
			}
			names, listens, targets = nil, nil, nil
		case ';':
			key, args := firstField(directive)
			switch key {
			case "server_name":
				for field := range strings.FieldsSeq(args) {
					if len(names) >= maxParsedRules {
						break
					}
					name := truncateString(strings.Trim(field, `"'`), 256)
					if name != "_" && structuralHost(name) && !slices.Contains(names, name) {
						names = append(names, name)
					}
				}
			case "listen":
				if len(listens) >= maxParsedRules {
					continue
				}
				for field := range strings.FieldsSeq(args) {
					field = strings.Trim(field, `"'`)
					addr := listenAddress(field)
					if addr == "" && strings.ContainsAny(field, ".:") && structuralHost(strings.Trim(field, "[]")) && len(field) <= 256 {
						addr = field // a bare address listens on nginx's default port
					}
					if addr != "" {
						if !slices.Contains(listens, addr) {
							listens = append(listens, addr)
						}
						break
					}
				}
			case "proxy_pass", "grpc_pass":
				scheme, rawTarget, ok := strings.Cut(strings.Trim(args, `"'`), "://")
				if !ok || len(targets) >= maxParsedRules {
					continue
				}
				port := 80
				switch scheme {
				case "https", "grpcs":
					port = 443
				case "http", "grpc":
				default:
					continue
				}
				target := proxyAuthority(rawTarget)
				if group := upstreams[target]; len(group) > 0 {
					targets = append(targets, group[:min(len(group), maxParsedRules-len(targets))]...)
				} else if h, p, ok := splitHostPortDefault(target, port); ok {
					targets = append(targets, nginxUpstreamTarget{h, p})
				}
			}
		}
	}
	return rules.sorted()
}
