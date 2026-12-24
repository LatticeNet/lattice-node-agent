package collect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestNginxEveryListenAndName(t *testing.T) {
	edges := ParseNginxProxyEdges([]byte(`http { server {
		location / { proxy_pass https://user:PLANTED-SECRET@localhost:8080?token=PLANTED-SECRET; }
		listen 80 default_server; listen [::]:80 deferred;
		listen 443 ssl http2; listen 443 quic reuseport;
		server_name a.example.org b.example.org; server_name *.example.org;
		proxy_set_header X-Test "ignored; server_name PLANTED-SECRET;";
	} server { server_name _; proxy_pass http://[::1]:8081; } }`))
	if len(edges) != 10 {
		t.Fatalf("rules: %+v", edges)
	}
	for _, listen := range []string{"80", "[::]:80", "443"} {
		for _, name := range []string{"a.example.org", "b.example.org", "*.example.org"} {
			want := ProxyEdge{SourceAddr: listen, ServerName: name, TargetHost: "localhost", TargetPort: 8080, Proto: "http"}
			if !slices.Contains(edges, want) {
				t.Errorf("missing %+v", want)
			}
		}
	}
	if edges[0] != (ProxyEdge{TargetHost: "::1", TargetPort: 8081, Proto: "http"}) {
		t.Errorf("unnamed default: %+v", edges[0])
	}
}

func TestParseCaddyProxyEdges(t *testing.T) {
	edges := ParseCaddyProxyEdges([]byte(`{
	admin localhost:2019
}
git.example.org, http://git.example.org:8080 {
	handle /api/* {
		reverse_proxy @api -- localhost:7001 [::1]:7002 unix//run/api.sock {
			header_up Host ignore:1000
		}
	}
}
*.example.org:8443 { reverse_proxy /api/* https://127.0.0.1:8443 }
http://plain.example.org { reverse_proxy localhost:9900 }
`))
	if len(edges) != 6 {
		t.Fatalf("rules: %+v", edges)
	}
	for _, listen := range []string{"443", "8080"} {
		for host, port := range map[string]int{"localhost": 7001, "::1": 7002} {
			want := ProxyEdge{SourceAddr: listen, ServerName: "git.example.org", TargetHost: host, TargetPort: port, Proto: "http"}
			if !slices.Contains(edges, want) {
				t.Errorf("missing %+v", want)
			}
		}
	}
	if !slices.Contains(edges, ProxyEdge{SourceAddr: "8443", ServerName: "*.example.org", TargetHost: "127.0.0.1", TargetPort: 8443, Proto: "http"}) || !slices.Contains(edges, ProxyEdge{SourceAddr: "80", ServerName: "plain.example.org", TargetHost: "localhost", TargetPort: 9900, Proto: "http"}) {
		t.Errorf("site addresses: %+v", edges)
	}
}

func TestParseCloudflaredEdges(t *testing.T) {
	edges := ParseCloudflaredEdges([]byte(`service: http://ignored:8089
ingress:
- hostname: 'git.example.org'
  service: "http://user:PLANTED-SECRET@localhost:8080/private?token=PLANTED-SECRET"
  originRequest:
    service: http://ignored:8090
- service: https://127.0.0.1:8443
  hostname: "*.example.org" # comment
- service: tcp://[::1]:22
- service: http_status:404
- service: hello_world
- service: bastion
- service: socks-proxy
- service: unix:/tmp/test.sock
other:
  - service: http://ignored:8089
`))
	want := []ProxyEdge{
		{TargetHost: "::1", TargetPort: 22, Proto: "tcp"},
		{ServerName: "*.example.org", TargetHost: "127.0.0.1", TargetPort: 8443, Proto: "http"},
		{ServerName: "git.example.org", TargetHost: "localhost", TargetPort: 8080, Proto: "http"},
	}
	if !slices.Equal(edges, want) {
		t.Fatalf("rules: %+v", edges)
	}
}

func TestFrontBatchesContainOnlyStructuralRules(t *testing.T) {
	h := newHost(t)
	for i, name := range []string{"caddy", "cloudflared", "nginx", "realm", "api"} {
		h.start(fakeProcess{pid: i + 10, exe: "/bin/" + name, cgroup: "/system.slice/" + name + ".service"})
		h.list += name + ".service loaded active running x\n"
		h.show += shown(name+".service", "active", "running", "/etc/systemd/system/"+name+".service")
	}
	h.ss = `tcp LISTEN 0 128 *:7001 *:* users:(("api",pid=14,fd=4))` + "\n"
	h.files["/etc/caddy/Caddyfile"] = `app.example.org {
	basic_auth {
		PLANTED-SECRET example
	}
	header Set-Cookie PLANTED-SECRET:7070
	header X-Example "unrelated
	reverse_proxy PLANTED-SECRET:7070
	text"
	respond <<BODY
	reverse_proxy PLANTED-SECRET:8080
	BODY
	reverse_proxy /PLANTED-SECRET/* localhost:7001 {
		header_up Authorization "Bearer PLANTED-SECRET"
	}
}`
	h.files["/etc/caddy/conf.d/other"] = `api.example.org {
	reverse_proxy @PLANTED-SECRET https://user:PLANTED-SECRET@external.example.org:7001/PLANTED-SECRET?token=PLANTED-SECRET
	reverse_proxy localhost:7999
}`
	h.files["/etc/caddy/conf.d/oversize"] = "PLANTED-SECRET { reverse_proxy localhost:7001 }\n" + strings.Repeat("#", maxFrontConfigBytes)
	h.files["/etc/cloudflared/config.yml"] = `credentials-file: /PLANTED-SECRET.json
token: PLANTED-SECRET
ingress:
  - hostname: git.example.org
    path: /PLANTED-SECRET
    service: http://user:PLANTED-SECRET@127.0.0.2:7001/PLANTED-SECRET?token=PLANTED-SECRET
    originRequest:
      httpHostHeader: PLANTED-SECRET
  - service: http_status:404
`
	h.files["/root/.cloudflared/config.yaml"] = "ingress:\n  - hostname: ssh.example.org\n    service: tcp://localhost:22\n"
	h.files["/etc/nginx/nginx.conf"] = "server { listen 443; proxy_pass https://external.example.org?token=PLANTED-SECRET; }"
	h.files["/etc/realm/sample.toml"] = `listen = "0.0.0.0:1234"
remote = "[::1]:7002"`
	units, _, err, _ := h.scan(scanTime) // services checks the encoded batch for secretMarker
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "service:node-1/systemd/"
	for name, rules := range map[string][]forwardRule{
		"caddy":       {{"443", "api.example.org", "external.example.org:7001", "http"}, {"443", "api.example.org", "localhost:7999", "http"}},
		"cloudflared": {{"", "ssh.example.org", "localhost:22", "tcp"}},
		"nginx":       {{"443", "", "external.example.org:443", "http"}},
		"realm":       {{"0.0.0.0:1234", "", "[::1]:7002", "tcp"}},
	} {
		s := units[prefix+name+".service"]
		if s.Labels["fronts"] != "whole" || !slices.Equal(s.forwards.Rules, rules) {
			t.Errorf("%s: %+v, %+v", name, s.Labels, s.forwards)
		}
		if name == "caddy" || name == "cloudflared" {
			if len(s.links) != 1 || s.links[0].Rel != "proxies_to" || s.links[0].To != prefix+"api.service" || s.links[0].Attrs["target_port"] != "7001" {
				t.Errorf("%s links: %+v", name, s.links)
			}
		}
	}
	if units[prefix+"api.service"].Labels["fronts"] != "" {
		t.Error("non-front marked whole")
	}
}

func TestForwardRulesStayWithinFactLimit(t *testing.T) {
	h := newHost(t)
	h.list = "nginx.service loaded failed failed x\n"
	h.show = shown("nginx.service", "failed", "failed", "/etc/systemd/system/nginx.service")
	var config strings.Builder
	config.WriteString("server { listen 80; server_name ")
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&config, "site%d.%s.example.org ", i, strings.Repeat("a", 60))
	}
	config.WriteString("; proxy_pass http://localhost:9000; }")
	h.files["/etc/nginx/nginx.conf"] = config.String()
	units, _, err, _ := h.scan(scanTime) // checks the server's 16 KiB per fact limit
	if err != nil {
		t.Fatal(err)
	}
	if n := len(units["service:node-1/systemd/nginx.service"].forwards.Rules); n == 0 || n > maxForwardRules {
		t.Errorf("got %d rules", n)
	}
}
