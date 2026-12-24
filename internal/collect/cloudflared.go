package collect

import (
	"bytes"
	"strings"
)

// ParseCloudflaredEdges reads scalar hostname and service fields directly
// under each ingress list item. Nested origin settings stay on the node.
func ParseCloudflaredEdges(raw []byte) []ProxyEdge {
	var rules proxyRules
	var name, service string
	flush := func() {
		scheme, rest, ok := strings.Cut(service, "://")
		if !ok {
			return
		}
		proto, port := "http", 80
		switch scheme {
		case "http":
		case "https":
			port = 443
		case "tcp":
			proto, port = "tcp", 0
		default:
			return
		}
		if host, p, ok := splitHostPortDefault(proxyAuthority(rest), port); ok {
			rules.add(ProxyEdge{ServerName: name, TargetHost: host, TargetPort: p, Proto: proto})
		}
	}
	inIngress := false
	listIndent, fieldIndent := -1, -1
	for line := range bytes.Lines(raw) {
		line, _, _ = bytes.Cut(line, []byte("#"))
		text := bytes.TrimSpace(line)
		if len(text) == 0 {
			continue
		}
		indent := len(line) - len(bytes.TrimLeft(line, " "))
		if !inIngress {
			inIngress = indent == 0 && string(text) == "ingress:"
			continue
		}
		if text[0] == '-' && (len(text) == 1 || text[1] == ' ') && (listIndent == -1 || indent == listIndent) {
			flush()
			name, service = "", ""
			listIndent = indent
			field := bytes.TrimSpace(text[1:])
			fieldIndent = indent + len(text) - len(field)
			if len(field) == 0 {
				fieldIndent = -1
				continue
			}
			text = field
		} else {
			if indent == 0 || indent <= listIndent {
				break
			}
			if listIndent == -1 {
				continue
			}
			if fieldIndent == -1 {
				fieldIndent = indent
			}
			if indent != fieldIndent {
				continue
			}
		}
		key, value, ok := bytes.Cut(text, []byte(":"))
		if !ok {
			continue
		}
		switch string(key) {
		case "hostname":
			host := string(bytes.Trim(bytes.TrimSpace(value), `"'`))
			if structuralHost(host) {
				name = host
			}
		case "service":
			service = string(bytes.Trim(bytes.TrimSpace(value), `"'`))
		}
	}
	flush()
	return rules.sorted()
}
