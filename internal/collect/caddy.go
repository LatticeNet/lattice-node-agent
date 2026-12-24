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
	var rules proxyRules
	var sites []ProxyEdge
	depth, skip := 0, 0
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
			// Quoted header values can span lines and contain braces or
			// text that looks just like another directive.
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
					default:
						skip = depth
					}
				}
				directive = ""
				continue
			case "}":
				if depth == skip {
					skip = 0
				}
				depth = max(0, depth-1)
				if depth == 0 {
					sites = nil
				}
				directive = ""
				continue
			}
			if skip > 0 {
				continue
			}
			if depth == 0 {
				for part := range strings.SplitSeq(token, ",") {
					if site, ok := caddySite(part); ok && len(sites) < maxParsedRules {
						sites = append(sites, site)
					}
				}
				continue
			}
			if directive == "" {
				directive = token
				continue
			}
			if directive != "reverse_proxy" || strings.HasPrefix(token, "@") || strings.HasPrefix(token, "/") || strings.HasPrefix(token, "-") || strings.HasPrefix(token, "unix/") {
				continue
			}
			token = strings.Trim(token, "\"`")
			if scheme, rest, ok := strings.Cut(token, "://"); ok {
				if scheme != "http" && scheme != "https" && scheme != "h2c" {
					continue
				}
				token = rest
			}
			host, port, ok := splitHostPortDefault(proxyAuthority(token), 0)
			if !ok {
				continue
			}
			for _, site := range sites {
				site.TargetHost, site.TargetPort = host, port
				rules.add(site)
				if len(rules.edges) == maxParsedRules {
					return rules.sorted()
				}
			}
		}
		if depth == 0 && !bytes.HasSuffix(bytes.TrimSpace(line), []byte(",")) {
			sites = nil
		}
	}
	return rules.sorted()
}
