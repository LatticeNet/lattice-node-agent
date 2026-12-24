package collect

import (
	"bytes"
	"strconv"
	"strings"
)

func caddySite(token string) (ProxyEdge, bool) {
	port := 443
	switch {
	case strings.HasPrefix(token, "http://"):
		port = 80
		token = strings.TrimPrefix(token, "http://")
	case strings.HasPrefix(token, "https://"):
		token = strings.TrimPrefix(token, "https://")
	case strings.Contains(token, "://"):
		return ProxyEdge{}, false
	}
	token = proxyAuthority(token)
	var name string
	if strings.HasPrefix(token, ":") {
		port, _ = strconv.Atoi(token[1:])
		if port < 1 || port > 65535 {
			return ProxyEdge{}, false
		}
	} else {
		var ok bool
		name, port, ok = splitHostPortDefault(token, port)
		if !ok {
			return ProxyEdge{}, false
		}
	}
	return ProxyEdge{ServerName: name, SourceAddr: strconv.Itoa(port), Proto: "http"}, true
}

// ParseCaddyProxyEdges reads site addresses and reverse_proxy arguments.
// Only routing blocks can contain more routes. In particular, the arguments
// of headers, authentication and transport directives are never upstreams.
func ParseCaddyProxyEdges(raw []byte) []ProxyEdge {
	edges, _ := parseCaddyProxyEdges(raw)
	return edges
}

func caddyTarget(token string) (string, int, bool) {
	token = strings.Trim(token, "\"`")
	if strings.HasPrefix(token, "unix/") {
		return "unix", 0, true
	}
	port := 0
	if scheme, rest, ok := strings.Cut(token, "://"); ok {
		switch scheme {
		case "https":
			port = 443
		case "http", "h2c":
			port = 80
		default:
			return "", 0, false
		}
		token = rest
	}
	token = proxyAuthority(token)
	if strings.HasPrefix(token, ":") {
		token = "localhost" + token
	}
	return splitHostPortDefault(token, port)
}

func parseCaddyProxyEdges(raw []byte) ([]ProxyEdge, bool) {
	var rules proxyRules
	var sites []ProxyEdge
	depth, skip, proxyDepth := 0, 0, 0
	complete, hasProxy, hasTarget := true, false, false
	var heredoc string
	var quote byte
	for line := range bytes.Lines(raw) {
		if heredoc != "" {
			if string(bytes.TrimSpace(line)) == heredoc {
				heredoc = ""
			}
			continue
		}
		directive := ""
		for field := range bytes.FieldsSeq(line) {
			// Quoted header values and response bodies may themselves
			// contain braces and text that looks like a directive.
			if quote != 0 {
				if field[len(field)-1] == quote && !bytes.HasSuffix(field, []byte(`\"`)) {
					quote = 0
				}
				continue
			}
			if field[0] == '"' || field[0] == '`' {
				if len(field) < 2 || field[len(field)-1] != field[0] || bytes.HasSuffix(field, []byte(`\"`)) {
					quote = field[0]
					continue
				}
			}
			if field[0] == '#' {
				break
			}
			token := string(field)
			if strings.HasPrefix(token, "<<") && len(token) > 2 {
				heredoc = token[2:]
				break
			}
			switch token {
			case "{":
				depth++
				if depth > 1 && skip == 0 {
					switch directive {
					case "handle", "handle_path", "route", "handle_errors":
					case "reverse_proxy":
						proxyDepth = depth
					default:
						skip = depth
					}
				}
				directive = ""
				continue
			case "}":
				if depth == 0 {
					complete = false
					continue
				}
				if depth == skip {
					skip = 0
				}
				if depth == proxyDepth {
					proxyDepth = 0
				}
				depth--
				if depth == 0 {
					if !hasProxy {
						for _, site := range sites {
							rules.add(site)
						}
					} else if !hasTarget {
						complete = false
					}
					sites, hasProxy, hasTarget = nil, false, false
				}
				directive = ""
				continue
			}
			if skip > 0 {
				if directive == "" {
					directive = token
					if directive == "import" || directive == "reverse_proxy" {
						complete = false
					}
				}
				continue
			}
			if token == "import" && directive == "" {
				complete = false
				directive = "import"
				continue
			}
			if directive == "import" {
				continue
			}
			if depth == 0 {
				for part := range strings.SplitSeq(token, ",") {
					if part == "" {
						continue
					}
					if site, ok := caddySite(part); ok && !strings.Contains(part, "{$") && len(sites) < maxParsedRules {
						sites = append(sites, site)
					} else {
						complete = false
					}
				}
				continue
			}
			if directive == "" {
				directive = token
				if directive == "reverse_proxy" {
					hasProxy = true
				}
				if strings.HasPrefix(directive, "@") || directive == "php_fastcgi" || directive == "forward_auth" || directive == "dynamic" && proxyDepth != 0 {
					complete = false
				}
				continue
			}
			if directive != "reverse_proxy" && !(directive == "to" && depth == proxyDepth) {
				continue
			}
			if strings.HasPrefix(token, "@") || strings.HasPrefix(token, "/") || strings.HasPrefix(token, "-") {
				continue
			}
			host, port, ok := caddyTarget(token)
			if !ok {
				complete = false
				continue
			}
			hasTarget = true
			for _, site := range sites {
				site.TargetHost, site.TargetPort = host, port
				rules.add(site)
				if len(rules.edges) == maxParsedRules {
					return rules.sorted(), false
				}
			}
		}
		if depth == 0 && len(sites) > 0 && !bytes.HasSuffix(bytes.TrimSpace(line), []byte(",")) {
			// A single site without braces is outside the block grammar.
			complete = false
			sites = nil
		}
	}
	return rules.sorted(), complete && depth == 0 && len(sites) == 0 && quote == 0 && heredoc == "" && len(rules.edges) < maxParsedRules
}
