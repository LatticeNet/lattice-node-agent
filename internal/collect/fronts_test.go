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
	if len(edges) != 8 {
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
		{Proto: "http"},
		{TargetHost: "::1", TargetPort: 22, Proto: "tcp"},
		{TargetHost: "unix", Proto: "http"},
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
		"cloudflared": {{"", "", "", "http"}, {"", "ssh.example.org", "localhost:22", "tcp"}},
		"nginx":       {{"443", "", "external.example.org:443", "http"}},
		"realm":       {{"0.0.0.0:1234", "", "[::1]:7002", "tcp"}},
	} {
		s := units[prefix+name+".service"]
		whole := name != "caddy" && name != "cloudflared" // oversized file and ambiguous tunnel, respectively
		if (s.Labels["fronts"] == "whole") != whole || !slices.Equal(s.forwards.Rules, rules) {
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
	s := units["service:node-1/systemd/nginx.service"]
	if s.Labels["fronts"] != "" {
		t.Error("truncated rules marked whole")
	}
	if n := len(s.forwards.Rules); n == 0 || n > maxForwardRules {
		t.Errorf("got %d rules", n)
	}
}

func scanFront(t *testing.T, name string, files map[string]string) service {
	t.Helper()
	h := newHost(t)
	h.list = name + ".service loaded active running x\napi.service loaded active running x\n"
	h.show = shown(name+".service", "active", "running", "/etc/systemd/system/"+name+".service") + shown("api.service", "active", "running", "/etc/systemd/system/api.service")
	h.start(fakeProcess{pid: 14, exe: "/bin/api", cgroup: "/system.slice/api.service"})
	h.ss = `tcp LISTEN 0 128 *:7001 *:* users:(("api",pid=14,fd=4))` + "\n"
	h.files = files
	units, _, err, _ := h.scan(scanTime)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := units["service:node-1/systemd/"+name+".service"]
	if !ok {
		t.Fatal("missing front")
	}
	return s
}

func TestFrontsWholeRequiresEveryFileAndEveryRule(t *testing.T) {
	for name, configs := range map[string][]string{
		"nginx":       {`include /srv/sites/*.conf;`, `stream { server {listen 123; proxy_pass pool;} }`, `server { fastcgi_pass localhost:123; }`, `server { uwsgi_pass app; }`, `server { scgi_pass app; }`, `server { proxy_pass http://$backend; }`, `server { proxy_pass http://u:12/PLANTED-SECRET@127.0.0.1:9; }`, `server { content_by_lua_block { -- don't parse me } }`},
		"caddy":       {"import sites/*", "git.example.org {\n @a host a.example.org\n reverse_proxy @a localhost:7001\n}", "{$DOMAIN} { file_server }", "site.example.org\nreverse_proxy localhost:7001"},
		"cloudflared": {"ingress:\n- service: ssh://localhost:22", "ingress:\n- service: bastion", "ingress:\n- service: socks-proxy", "ingress:\n- {hostname: test, service: http://localhost:7001}"},
	} {
		path := map[string]string{"nginx": "/etc/nginx/nginx.conf", "caddy": "/etc/caddy/Caddyfile", "cloudflared": "/etc/cloudflared/config.yaml"}[name]
		for _, config := range configs {
			s := scanFront(t, name, map[string]string{path: config})
			if s.Labels["fronts"] != "" {
				t.Errorf("%s marked whole: %s", name, config)
			}
			for _, r := range s.forwards.Rules {
				if r.Target == "u:12" {
					t.Error("malformed userinfo treated as a host")
				}
			}
		}
	}
	if s := scanFront(t, "nginx", nil); s.Labels["fronts"] != "" {
		t.Error("no files marked whole")
	}
	files := map[string]string{"/etc/nginx/nginx.conf": "server { listen 80; }"}
	for i := 0; i <= maxGlobMatches; i++ {
		files[fmt.Sprintf("/etc/nginx/conf.d/%d.conf", i)] = "# empty"
	}
	if s := scanFront(t, "nginx", files); s.Labels["fronts"] != "" {
		t.Error("truncated glob marked whole")
	}
	for _, tc := range []struct {
		count  int
		target string
	}{{maxLinks + 1, "proxy_pass http://localhost:7001;"}, {maxForwardRules + 1, "return 200;"}, {180, "proxy_pass https://a-long-enough-address-to-exceed-the-byte-limit.example.org;"}} {
		var names strings.Builder
		for i := range tc.count {
			fmt.Fprintf(&names, " n%d", i)
		}
		s := scanFront(t, "nginx", map[string]string{"/etc/nginx/nginx.conf": "server { listen 80; server_name" + names.String() + "; " + tc.target + " }"})
		if n := len(s.links) + len(s.forwards.Rules); s.Labels["fronts"] != "" || n == 0 || n >= tc.count {
			t.Errorf("%s: %d of %d rules, labels %v", tc.target, n, tc.count, s.Labels)
		}
	}
}

func TestFrontAnswersAndUnixTargets(t *testing.T) {
	for _, tc := range []struct {
		name, path, config string
		want               []forwardRule
	}{
		{"nginx", "/etc/nginx/nginx.conf", `include /etc/nginx/conf.d/*.conf; include /etc/nginx/sites-enabled/*; include mime.types;
upstream local { server unix:/run/PLANTED-SECRET; }
server # keep the server token
{ listen 80; server_name a.example.org # keep the first name
 b.example.org; location / { return 302 /#/login; } }
server {listen 443; server_name ~^PLANTED-SECRET$; proxy_pass http://local;}
server {listen 81; server_name c.example.org; proxy_pass http://unix:/run/PLANTED-SECRET;}`,
			[]forwardRule{{"443", "~", "unix", "http"}, {"80", "a.example.org", "", "http"}, {"80", "b.example.org", "", "http"}, {"81", "c.example.org", "unix", "http"}}},
		{"caddy", "/etc/caddy/Caddyfile", `a.example.org { file_server }
b.example.org { reverse_proxy :9001 }
c.example.org { reverse_proxy { to https://one.example.org http://two.example.org unix//PLANTED-SECRET } }`,
			[]forwardRule{{"443", "a.example.org", "", "http"}, {"443", "b.example.org", "localhost:9001", "http"}, {"443", "c.example.org", "one.example.org:443", "http"}, {"443", "c.example.org", "two.example.org:80", "http"}, {"443", "c.example.org", "unix", "http"}}},
		{"realm", "/etc/realm/site.toml", `[[endpoints]]
remote = 'localhost:9090'
listen = '0.0.0.0:1234'
[[endpoints]]
remote = "localhost:9091"
listen = "0.0.0.0:1235"`, []forwardRule{{"0.0.0.0:1234", "", "localhost:9090", "tcp"}, {"0.0.0.0:1235", "", "localhost:9091", "tcp"}}},
	} {
		s := scanFront(t, tc.name, map[string]string{tc.path: tc.config})
		if s.Labels["fronts"] != "whole" || !slices.Equal(s.forwards.Rules, tc.want) {
			t.Errorf("%s: %v, %+v", tc.name, s.Labels, s.forwards)
		}
	}
}

func TestCloudflaredTunnelIdentity(t *testing.T) {
	const path = "/etc/cloudflared/config.yml"
	const ingress = `ingress:
  - hostname: a.example.org
    service: hello_world
  - hostname: b.example.org
    service: unix:/run/PLANTED-SECRET
  - service: http_status:404
`
	for _, id := range []string{"0CFB1543-641D-4A52-A687-5DC85E9BA22D", "Example-Tunnel"} {
		s := scanFront(t, "cloudflared", map[string]string{path: ingress + "tunnel: '" + id + "'\n"})
		want := []forwardRule{{"", "", "", "http"}, {"", "a.example.org", "", "http"}, {"", "b.example.org", "unix", "http"}}
		if s.Labels["fronts"] != "whole" || s.Labels["tunnel"] != strings.ToLower(id) || !slices.Equal(s.forwards.Rules, want) {
			t.Errorf("%s: %v, %+v", id, s.Labels, s.forwards)
		}
	}
	for _, files := range []map[string]string{
		{path: "tunnel: /PLANTED-SECRET\n" + ingress},
		{path: "tunnel: one\n" + ingress, "/root/.cloudflared/config.yaml": "tunnel: two\n" + ingress},
	} {
		s := scanFront(t, "cloudflared", files)
		if s.Labels["fronts"] != "" || s.Labels["tunnel"] != "" {
			t.Errorf("ambiguous or invalid tunnel: %v", s.Labels)
		}
	}
}
