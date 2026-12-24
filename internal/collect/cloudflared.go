package collect

import (
	"bytes"
	"regexp"
	"strings"
)

var tunnelIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

// ParseCloudflaredEdges reads scalar hostname and service fields directly
// under each ingress list item. Nested origin settings stay on the node.
func ParseCloudflaredEdges(raw []byte) []ProxyEdge {
	edges, _, _ := parseCloudflaredEdges(raw)
	return edges
}

func cloudflaredTarget(service string) (ProxyEdge, bool) {
	e := ProxyEdge{Proto: "http"}
	switch {
	case strings.HasPrefix(service, "http_status:"), service == "hello_world":
		return e, true
	case strings.HasPrefix(service, "unix:"):
		e.TargetHost = "unix"
		return e, true
	}
	scheme, rest, ok := strings.Cut(service, "://")
	if !ok {
		return e, false
	}
	port := 80
	switch scheme {
	case "http":
	case "https":
		port = 443
	case "tcp":
		e.Proto, port = "tcp", 0
	default:
		return e, false
	}
	e.TargetHost, e.TargetPort, ok = splitHostPortDefault(proxyAuthority(rest), port)
	return e, ok
}

func cloudflaredShadows(earlier, later string) bool {
	earlier, later = strings.ToLower(strings.TrimSuffix(earlier, ".")), strings.ToLower(strings.TrimSuffix(later, "."))
	switch {
	case earlier == "" || earlier == "*":
		return true
	case later == "" || later == "*":
		return false
	case earlier == later:
		return true
	case strings.HasPrefix(earlier, "*."):
		return strings.HasSuffix(later, earlier[1:])
	}
	return false
}

func parseCloudflaredEdges(raw []byte) ([]ProxyEdge, string, bool) {
	var rules proxyRules
	var seenNames []string
	var name, service, tunnel string
	complete, inIngress, sawIngress := true, false, false
	listIndent, fieldIndent := -1, -1
	flush := func() {
		if listIndent == -1 {
			return
		}
		for _, prev := range seenNames {
			if cloudflaredShadows(prev, name) {
				complete = false
			}
		}
		seenNames = append(seenNames, name)
		if e, ok := cloudflaredTarget(service); ok {
			e.ServerName = name
			rules.add(e)
		} else {
			complete = false
		}
		name, service = "", ""
	}
	for line := range bytes.Lines(raw) {
		// A fragment in a URL is part of the scalar, not a YAML comment.
		for i, c := range line {
			if c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				line = line[:i]
				break
			}
		}
		text := bytes.TrimSpace(line)
		if len(text) == 0 {
			continue
		}
		indent := len(line) - len(bytes.TrimLeft(line, " "))
		item := text[0] == '-' && (len(text) == 1 || text[1] == ' ')
		if indent == 0 && !item {
			if inIngress {
				flush()
				inIngress = false
				listIndent = -1
			}
			key, value, _ := bytes.Cut(text, []byte(":"))
			switch string(key) {
			case "ingress":
				if sawIngress || len(bytes.TrimSpace(value)) != 0 {
					complete = false
				}
				inIngress, sawIngress = true, true
			case "tunnel":
				id := string(bytes.Trim(bytes.TrimSpace(value), `"'`))
				if tunnel == "" && tunnelIDPattern.MatchString(id) {
					tunnel = strings.ToLower(id)
				} else {
					tunnel = ""
					complete = false
				}
			}
			continue
		}
		if !inIngress {
			continue
		}
		if bytes.HasPrefix(text, []byte("httpHostHeader:")) {
			complete = false
		}
		if item && (listIndent == -1 || indent == listIndent) {
			flush()
			listIndent = indent
			field := bytes.TrimSpace(text[1:])
			fieldIndent = indent + len(text) - len(field)
			if len(field) == 0 {
				fieldIndent = -1
				continue
			}
			text = field
		} else {
			if listIndent == -1 || indent <= listIndent {
				complete = false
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
			complete = false
			continue
		}
		switch string(key) {
		case "hostname":
			host := string(bytes.Trim(bytes.TrimSpace(value), `"'`))
			if host == "*" {
				name = ""
			} else if structuralHost(host) {
				name = host
			} else {
				complete = false
			}
		case "service":
			service = string(bytes.Trim(bytes.TrimSpace(value), `"'`))
		case "originRequest":
		default:
			// Flow-style items, aliases and path conditions cannot be
			// represented by a hostname-only rule.
			complete = false
		}
	}
	flush()
	return rules.sorted(), tunnel, complete && sawIngress && len(rules.edges) > 0 && len(rules.edges) < maxParsedRules
}
