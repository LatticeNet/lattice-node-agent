package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// secretMarker is planted wherever a collector must not look.
const secretMarker = "PLANTED-SECRET"

type fakeProcess struct {
	pid    int
	exe    string // empty for a kernel thread
	cgroup string
	uid    int
}

// host is a machine made of files and canned command output.
type host struct {
	t           *testing.T
	proc        string
	ss          string
	established string
	list        string
	unitFiles   string
	show        string
	fail        map[string]error
	docker      string
	dockerErr   error
	files       map[string]string
	etc         string // where sync writes files
	calls       map[string]int
	roster      *Roster
	units       *UnitsCollector
}

func newHost(t *testing.T, processes ...fakeProcess) *host {
	h := &host{t: t, proc: t.TempDir(), etc: t.TempDir(), calls: map[string]int{}, files: map[string]string{}, fail: map[string]error{}}
	h.write("sys/net/ipv4/ip_local_port_range", "32768\t60999\n")
	for _, p := range processes {
		h.start(p)
	}
	h.roster = &Roster{ProcRoot: h.proc, DockerDir: filepath.Join(h.proc, "containers"), Docker: func(context.Context) ([]byte, error) {
		h.calls["docker"]++
		return []byte(h.docker), h.dockerErr
	}}
	h.units = &UnitsCollector{Roster: h.roster, Fronts: FrontConfigs{Root: h.etc}}
	return h
}

// sync puts the configuration files of the test on disk, where the collectors
// read them.
func (h *host) sync() {
	h.t.Helper()
	for name, content := range h.files {
		path := filepath.Join(h.etc, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			h.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *host) write(name, content string) {
	h.t.Helper()
	path := filepath.Join(h.proc, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) start(p fakeProcess) {
	h.t.Helper()
	dir := strconv.Itoa(p.pid)
	h.write(dir+"/cgroup", "0::"+p.cgroup+"\n")
	h.write(dir+"/status", fmt.Sprintf("Name:\tx\nUid:\t%d\t%d\t%d\t%d\n", p.uid, p.uid, p.uid, p.uid))
	h.write(dir+"/cmdline", p.exe+"\x00--token\x00"+secretMarker)
	h.write(dir+"/environ", "API_KEY="+secretMarker)
	if p.exe != "" {
		if err := os.Symlink(p.exe, filepath.Join(h.proc, dir, "exe")); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *host) run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name
	if name == "ss" {
		switch strings.Join(args, " ") {
		case "-tnpH state established dst 127.0.0.0/8 or dst [::1] or dst [::ffff:127.0.0.0]/104":
			key = "established"
		case "-tnpH state established":
			key = "fallback"
		}
	}
	if name == "systemctl" {
		key = args[0]
	}
	h.calls[key]++
	if err := h.fail[key]; err != nil {
		return nil, err
	}
	switch key {
	case "ss":
		return []byte(h.ss), nil
	case "established", "fallback":
		return []byte(h.established), nil
	case "list-units":
		return []byte(h.list), nil
	case "list-unit-files":
		return []byte(h.unitFiles), nil
	case "show":
		joined := strings.Join(args, " ")
		for _, property := range []string{"ExecStart", "Environment", "StatusText", "Description"} {
			if strings.Contains(joined, property) {
				h.t.Errorf("systemctl show asked for %s", property)
			}
		}
		return []byte(h.show), nil
	}
	return nil, fmt.Errorf("unexpected command %s", name)
}

// scan runs one cycle and returns the services by id.
func (h *host) scan(at time.Time) (units, containers map[string]service, unitsErr, containersErr error) {
	h.t.Helper()
	h.sync()
	cache := NewCommandCache(h.run)
	u, unitsErr := h.units.Collect(context.Background(), "node-1", at, cache)
	c, containersErr := ContainersCollector{Roster: h.roster}.Collect(context.Background(), "node-1", at, cache)
	return services(h.t, u), services(h.t, c), unitsErr, containersErr
}

type service struct {
	model.GraphEntity
	spec     serviceSpec
	state    serviceState
	listen   listenSet
	forwards struct {
		Rules []forwardRule `json:"rules"`
	}
	links []model.GraphEdge
}

func services(t *testing.T, batch model.FactBatch) map[string]service {
	t.Helper()
	assertValidGraphBatch(t, batch)
	if raw, _ := json.Marshal(batch); strings.Contains(string(raw), secretMarker) {
		t.Fatalf("a planted secret is in the %s batch: %s", batch.Collector, raw)
	}
	out := map[string]service{}
	for _, e := range batch.Entities {
		if _, dup := out[e.ID]; dup {
			t.Fatalf("id %s covers two services", e.ID)
		}
		out[e.ID] = service{GraphEntity: e}
	}
	for _, f := range batch.Facts {
		s := out[f.Entity]
		var err error
		switch f.Key {
		case "service.spec":
			err = json.Unmarshal(f.Value, &s.spec)
		case "service.state":
			err = json.Unmarshal(f.Value, &s.state)
		case "service.listen":
			err = json.Unmarshal(f.Value, &s.listen)
		case "service.forwards":
			err = json.Unmarshal(f.Value, &s.forwards)
		default:
			t.Fatalf("fact key %s is not one the server knows", f.Key)
		}
		if err != nil {
			t.Fatal(err)
		}
		out[f.Entity] = s
	}
	for _, e := range batch.Edges {
		if e.Rel != "runs_on" {
			s := out[e.From]
			s.links = append(s.links, e)
			out[e.From] = s
		}
	}
	return out
}

func shown(id, active, sub, fragment string, extra ...string) string {
	return strings.Join(append([]string{"Id=" + id, "ActiveState=" + active, "SubState=" + sub, "FragmentPath=" + fragment}, extra...), "\n") + "\n\n"
}

var scanTime = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func keys(m map[string]service) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// The paths are real ones from a survey of 43 nodes.
func TestEveryProcessHasOneOwner(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 4)
	for path, want := range map[string]owner{
		"/system.slice/lattice-agent.service":                                                 {kind: ownerUnit, name: "lattice-agent.service"},
		"/system.slice/systemd-udevd.service/udev":                                            {kind: ownerUnit, name: "systemd-udevd.service"},
		`/system.slice/system-serial\x2dgetty.slice/serial-getty@ttyS0.service`:               {kind: ownerUnit, name: "serial-getty@ttyS0.service"},
		"/system.slice/docker-" + id + ".scope":                                               {kind: ownerContainer, name: id},
		"/docker/" + id:                                                                       {kind: ownerContainer, name: id},
		"/init.scope":                                                                         {kind: ownerInit},
		"/user.slice/user-1000.slice/session-3.scope":                                         {},
		"/user.slice/user-1000.slice/user@1000.service/init.scope":                            {kind: ownerUnit, name: "user@1000.service"},
		"/user.slice/user-1000.slice/user@1000.service/app.slice/tmux.service":                {kind: ownerUserUnit, name: "tmux.service", uid: "1000"},
		"/user.slice/user-1000.slice/user@1000.service/tmux-spawn-ff5f1828.scope":             {},
		"/user.slice/user-1000.slice/user@1000.service/app.slice/app-com.google.Chrome.scope": {},
	} {
		if got := ownerOfCgroup(path); got != want {
			t.Errorf("%s: got %+v, want %+v", path, got, want)
		}
	}
	if got := cgroupPath("12:pids:/x\n1:name=systemd:/system.slice/a.service\n0::/\n"); got != "/system.slice/a.service" {
		t.Errorf("a host with systemd on cgroup v1: got %q", got)
	}
}

func TestServiceIDsStayDistinctAndValid(t *testing.T) {
	if got := serviceID("n", "systemd", "worker@2.service"); got != "service:n/systemd/worker@2.service" {
		t.Errorf("a valid name must be kept as it is, got %s", got)
	}
	long := strings.Repeat("a", 300)
	seen := map[string]string{}
	for _, name := range []string{"foo@a.service", "foo_a.service", `foo\x2da.service`, "foo_x2da.service", "foo a.service", "foo/a.service", "Foo_a.service", "", long + "1", long + "2"} {
		id := serviceID("node-1", "systemd", name)
		if !testGraphIdentRe.MatchString(id) {
			t.Errorf("%q gives %q, which the server refuses", name, id)
		}
		if other, dup := seen[id]; dup {
			t.Errorf("%q and %q are both %s", name, other, id)
		}
		seen[id] = name
	}
}

func TestUnitsAreListedByNameWhetherOrNotTheyListen(t *testing.T) {
	h := newHost(t,
		fakeProcess{pid: 1, exe: "/usr/lib/systemd/systemd", cgroup: "/init.scope"},
		fakeProcess{pid: 2, cgroup: "/"},
		fakeProcess{pid: 10, exe: "/opt/lattice/lattice-agent", cgroup: "/system.slice/lattice-agent.service"},
		fakeProcess{pid: 20, exe: "/usr/local/bin/dnsproxy", cgroup: "/system.slice/dnsproxy-server.service"},
		fakeProcess{pid: 21, exe: "/usr/local/bin/dnsproxy", cgroup: "/system.slice/dnsproxy-2096.service"},
		fakeProcess{pid: 30, exe: "/root/bark/bark-server_linux_amd64_v4 (deleted)", cgroup: "/system.slice/bark-server.service"},
		fakeProcess{pid: 40, exe: "/usr/bin/croc", cgroup: "/user.slice/user-0.slice/session-9.scope"},
		fakeProcess{pid: 41, exe: "/usr/bin/bash", cgroup: "/user.slice/user-1000.slice/session-3.scope", uid: 1000},
		fakeProcess{pid: 42, exe: "/usr/bin/bash", cgroup: "/user.slice/user-1000.slice/session-4.scope", uid: 1000},
		fakeProcess{pid: 50, exe: "/usr/bin/syncthing", cgroup: "/user.slice/user-1000.slice/user@1000.service/app.slice/syncthing.service", uid: 1000},
	)
	h.ss = `tcp LISTEN 0 4096 *:2053 *:* users:(("dnsproxy",pid=20,fd=3))
tcp LISTEN 0 4096 *:2096 *:* users:(("dnsproxy",pid=21,fd=3))
tcp LISTEN 0 4096 127.0.0.1:7001 0.0.0.0:* users:(("bark-server_lin",pid=30,fd=3))
tcp LISTEN 0 4096 0.0.0.0:9009 0.0.0.0:* users:(("croc",pid=40,fd=3))
`
	h.list = `lattice-agent.service loaded active running Lattice node agent
dnsproxy-server.service loaded active running a
dnsproxy-2096.service loaded active running b
bark-server.service loaded active running c
spark-master.service loaded activating auto-restart d
certbot.service loaded failed failed e
apt-daily.service loaded inactive dead g
e2scrub_reap.service loaded active exited h
missing.service not-found inactive dead missing.service
`
	// systemd has forgotten sing-box: stopped and disabled.
	h.unitFiles = "sing-box.service disabled enabled\nlattice-agent.service enabled enabled\ndbus-org.example.service alias -\ngetty@.service enabled enabled\nold.service masked enabled\n"
	h.show = shown("lattice-agent.service", "active", "running", "/etc/systemd/system/lattice-agent.service", "MainPID=10", "UnitFileState=enabled", "Result=success", "ActiveEnterTimestamp=Tue 2026-12-22 08:30:00 UTC") +
		shown("dnsproxy-server.service", "active", "running", "/etc/systemd/system/dnsproxy-server.service", "MainPID=20") +
		shown("dnsproxy-2096.service", "active", "running", "/etc/systemd/system/dnsproxy-2096.service", "MainPID=21") +
		shown("bark-server.service", "active", "running", "/etc/systemd/system/bark-server.service", "MainPID=30") +
		shown("spark-master.service", "activating", "auto-restart", "/etc/systemd/system/spark-master.service", "NRestarts=140084", "Result=exit-code") +
		shown("certbot.service", "failed", "failed", "/usr/lib/systemd/system/certbot.service", "Result=exit-code") +
		shown("sing-box.service", "inactive", "dead", "/etc/systemd/system/sing-box.service", "UnitFileState=disabled") +
		shown("apt-daily.service", "inactive", "dead", "/usr/lib/systemd/system/apt-daily.service") +
		shown("e2scrub_reap.service", "active", "exited", "/usr/lib/systemd/system/e2scrub_reap.service")

	got, _, err, _ := h.scan(scanTime)
	if err != nil {
		t.Fatal(err)
	}
	const unit = "service:node-1/systemd/"
	want := []string{unit + "lattice-agent.service", unit + "dnsproxy-server.service", unit + "dnsproxy-2096.service", unit + "bark-server.service",
		unit + "spark-master.service", unit + "certbot.service", unit + "sing-box.service",
		"service:node-1/systemd-user/1000/syncthing.service", "service:node-1/process/0/croc", "service:node-1/process/1000/bash"}
	if len(got) != len(want) {
		t.Errorf("got %d services, want %d: %v", len(got), len(want), keys(got))
	}
	for _, id := range want {
		if _, ok := got[id]; !ok {
			t.Errorf("missing %s", id)
		}
	}

	agent := got[unit+"lattice-agent.service"]
	if len(agent.listen.Ports) != 0 || agent.state.Active != "active" || agent.state.Result != "" || agent.state.Since != "2026-12-22T08:30:00Z" || agent.spec.Enabled != "enabled" || agent.spec.Origin != "local" {
		t.Errorf("agent: %+v", agent)
	}
	if a, b := got[unit+"dnsproxy-server.service"].listen.Ports, got[unit+"dnsproxy-2096.service"].listen.Ports; fmt.Sprint(a, b) != "[tcp/*:2053] [tcp/*:2096]" {
		t.Errorf("two instances of one program must keep their own ports, got %v and %v", a, b)
	}
	if exe := got[unit+"bark-server.service"].Labels["exe"]; exe != "bark-server_linux_amd64_v4" {
		t.Errorf("the executable name must not be cut at 15 characters, got %q", exe)
	}
	if s := got[unit+"spark-master.service"].state; s.Restarts != 140000 || s.Sub != "auto-restart" || s.Result != "exit-code" {
		t.Errorf("crash loop: %+v", s)
	}
	if s := got[unit+"certbot.service"]; s.spec.Origin != "package" || s.state.Active != "failed" {
		t.Errorf("failed package unit: %+v", s)
	}
	if s := got["service:node-1/process/1000/bash"].state; s.Count != 2 {
		t.Errorf("loose processes are counted: %+v", s)
	}
	if p := got["service:node-1/process/0/croc"].listen.Ports; fmt.Sprint(p) != "[tcp/0.0.0.0:9009]" {
		t.Errorf("loose listener: %v", p)
	}
}

func TestSystemdIsAskedAgainOnlyWhenSomethingChanged(t *testing.T) {
	h := newHost(t, fakeProcess{pid: 10, exe: "/bin/a", cgroup: "/system.slice/a.service"})
	h.list, h.show = "a.service loaded active running a\n", shown("a.service", "active", "running", "/etc/systemd/system/a.service")
	asked := func(after time.Duration, want int, why string) {
		t.Helper()
		if _, _, err, _ := h.scan(scanTime.Add(after)); err != nil {
			t.Fatal(err)
		}
		if h.calls["show"] != want {
			t.Errorf("%s: systemctl show ran %d times, want %d", why, h.calls["show"], want)
		}
	}
	asked(0, 1, "first scan")
	asked(time.Minute, 1, "nothing changed")
	if err := os.RemoveAll(filepath.Join(h.proc, "10")); err != nil {
		t.Fatal(err)
	}
	h.start(fakeProcess{pid: 11, exe: "/bin/a", cgroup: "/system.slice/a.service"})
	asked(2*time.Minute, 2, "the unit restarted")
	asked(7*time.Minute, 3, "the answer is five minutes old")
}

func TestAThousandPortsStayOneFact(t *testing.T) {
	h := newHost(t, fakeProcess{pid: 10, exe: "/bin/sing-box", cgroup: "/system.slice/pool.service"})
	var ss strings.Builder
	for port := 25300; port < 26366; port++ {
		fmt.Fprintf(&ss, "tcp LISTEN 0 4096 127.0.0.1:%d 0.0.0.0:* users:((\"sing-box\",pid=10,fd=3))\n", port)
	}
	ss.WriteString("tcp LISTEN 0 4096 [::]:22 [::]:* users:((\"sing-box\",pid=10,fd=3))\n")
	h.ss = ss.String()
	h.list, h.show = "pool.service loaded active running a\n", shown("pool.service", "active", "running", "/etc/systemd/system/pool.service")
	got, _, err, _ := h.scan(scanTime)
	if err != nil {
		t.Fatal(err)
	}
	if l := got["service:node-1/systemd/pool.service"].listen; fmt.Sprint(l.Ports) != "[tcp/127.0.0.1:25300-26365 tcp/[::]:22]" || l.Truncated {
		t.Errorf("got %+v", l)
	}
	batch, err := SockMemCollector{}.Collect(context.Background(), "node-1", scanTime, NewCommandCache(h.run))
	if err != nil || len(batch.Entities) != 1 {
		t.Errorf("sockmem must leave loopback pools out, got %d listeners, err %v", len(batch.Entities), err)
	}

	var scattered []socket
	for port := 1; port < 1000; port += 2 {
		scattered = append(scattered, socket{"tcp", "0.0.0.0", port})
	}
	if ports, cut := portRanges(scattered, maxListenRanges); len(ports) != maxListenRanges || !cut {
		t.Errorf("got %d ranges, cut %v", len(ports), cut)
	}
}

func TestOutboundUDPSocketsAreNotListeners(t *testing.T) {
	h := newHost(t, fakeProcess{pid: 10, exe: "/bin/xray", cgroup: "/system.slice/xray.service"})
	h.list, h.show = "xray.service loaded active running a\n", shown("xray.service", "active", "running", "/etc/systemd/system/xray.service")
	line := func(port int) string {
		return fmt.Sprintf("udp UNCONN 0 0 *:%d *:* users:((\"xray\",pid=10,fd=3))\n", port)
	}
	listen := func(after time.Duration, ports ...int) listenSet {
		t.Helper()
		h.ss = ""
		for _, p := range ports {
			h.ss += line(p)
		}
		got, _, err, _ := h.scan(scanTime.Add(after))
		if err != nil {
			t.Fatal(err)
		}
		return got["service:node-1/systemd/xray.service"].listen
	}
	if l := listen(0, 443, 36443, 50001); fmt.Sprint(l.Ports, l.HighUDP) != "[udp/*:443] []" {
		t.Errorf("first scan: %+v", l)
	}
	if l := listen(8*time.Minute, 443, 36443, 50002); len(l.HighUDP) != 0 {
		t.Errorf("after 8 minutes: %+v", l)
	}
	if l := listen(16*time.Minute, 443, 36443, 50002); fmt.Sprint(l.HighUDP) != "[udp/*:36443]" {
		t.Errorf("only the socket held for 15 minutes counts: %+v", l)
	}
}

func TestContainersAreServicesOfTheirOwn(t *testing.T) {
	id := strings.Repeat("ab", 32)
	h := newHost(t,
		fakeProcess{pid: 10, exe: "/usr/bin/dockerd", cgroup: "/system.slice/docker.service"},
		fakeProcess{pid: 11, exe: "/usr/bin/docker-proxy", cgroup: "/system.slice/docker.service"},
		fakeProcess{pid: 12, exe: "/usr/sbin/nginx", cgroup: "/system.slice/nginx.service"},
		fakeProcess{pid: 13, exe: "/app/hostnet", cgroup: "/system.slice/docker-" + id + ".scope"},
	)
	h.ss = `tcp LISTEN 0 4096 127.0.0.1:8008 0.0.0.0:* users:(("docker-proxy",pid=11,fd=3))
tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=12,fd=3))
tcp LISTEN 0 4096 0.0.0.0:9100 0.0.0.0:* users:(("hostnet",pid=13,fd=3))
`
	h.established = `0 0 127.0.0.1:51000 127.0.0.1:8008 users:(("hostnet",pid=13,fd=11))
0 0 127.0.0.1:51001 127.0.0.1:443 users:(("hostnet",pid=13,fd=12))
`
	h.list = "docker.service loaded active running a\nnginx.service loaded active running b\n"
	h.show = shown("docker.service", "active", "running", "/usr/lib/systemd/system/docker.service") + shown("nginx.service", "active", "running", "/usr/lib/systemd/system/nginx.service")
	h.files["/etc/nginx/sites-enabled/nezha"] = "server {\n listen 443 ssl;\n server_name nezha.example.org;\n location /" + secretMarker + " { proxy_pass http://127.0.0.1:8008; }\n}\n"
	h.docker = `[
{"Id":"` + strings.Repeat("01", 32) + `","Names":["/nezha-dashboard"],"Image":"ghcr.io/nezhahq/nezha","State":"running","Status":"Up 3 months",
 "Labels":{"com.docker.compose.project":"dashboard","com.docker.compose.service":"dashboard","org.latticenet.service.group":"ops","org.latticenet.service.token":"` + secretMarker + `","traefik.auth":"` + secretMarker + `"},
 "Ports":[{"IP":"127.0.0.1","PrivatePort":8008,"PublicPort":8008,"Type":"tcp"},{"PrivatePort":9000,"Type":"tcp"}]},
{"Id":"` + id + `","Names":["/node-exporter"],"Image":"prom/node-exporter:v1.8.2","State":"restarting","Status":"Restarting (1) 5 seconds ago"},
{"Id":"` + strings.Repeat("02", 32) + `","Names":["/p-web-1"],"Image":"web","State":"running","Status":"Up 2 days (unhealthy)","Labels":{"com.docker.compose.project":"p","com.docker.compose.service":"web"}},
{"Id":"` + strings.Repeat("03", 32) + `","Names":["/p-web-2"],"Image":"web","State":"running","Status":"Up 2 days (healthy)","Labels":{"com.docker.compose.project":"p","com.docker.compose.service":"web"}},
{"Id":"` + strings.Repeat("04", 32) + `","Names":["/hello"],"Image":"hello-world","State":"exited","Status":"Exited (137) 6 months ago"}
]`

	units, got, unitsErr, err := h.scan(scanTime)
	if unitsErr != nil || err != nil {
		t.Fatal(unitsErr, err)
	}
	if len(got) != 4 || h.calls["docker"] != 1 || h.calls["ss"] != 1 {
		t.Errorf("got %v; docker asked %d times, ss %d", keys(got), h.calls["docker"], h.calls["ss"])
	}
	nezha := got["service:node-1/compose/dashboard/dashboard"]
	if fmt.Sprint(nezha.listen.Published) != "[tcp/127.0.0.1:8008]" {
		t.Errorf("published ports: %v", nezha.listen.Published)
	}
	if links := got["service:node-1/container/node-exporter"].links; len(links) != 2 || links[0].To != nezha.ID || links[1].To != "service:node-1/systemd/nginx.service" {
		t.Errorf("connections from a host-network container: %+v", links)
	}
	if p := got["service:node-1/container/node-exporter"].listen.Published; p == nil || len(p) != 0 {
		t.Errorf("host network requires an explicit empty published list, got %#v", p)
	}
	if nezha.Name != "nezha-dashboard" || fmt.Sprint(nezha.listen.Ports) != "[tcp/127.0.0.1:8008]" || nezha.Labels["lattice.group"] != "ops" || nezha.Labels["supervisor"] != "compose" {
		t.Errorf("nezha: %+v", nezha)
	}
	if e := got["service:node-1/container/node-exporter"]; e.state != (serviceState{Active: "activating", Sub: "restarting", ExitCode: 1}) || fmt.Sprint(e.listen.Ports) != "[tcp/0.0.0.0:9100]" {
		t.Errorf("a crash-looping container on the host network: %+v", e)
	}
	if w := got["service:node-1/compose/p/web"]; w.Name != "web" || w.state != (serviceState{Active: "active", Sub: "running", Result: "unhealthy", Count: 2, Replicas: 2}) {
		t.Errorf("two replicas are one service, and the unhealthy one shows: %+v", w)
	}
	if s := got["service:node-1/container/hello"].state; s.Active != "inactive" || s.ExitCode != 137 {
		t.Errorf("exited: %+v", s)
	}

	if p := units["service:node-1/systemd/docker.service"].listen.Ports; len(p) != 0 {
		t.Errorf("a published port belongs to the container, not to Docker: %v", p)
	}
	links := units["service:node-1/systemd/nginx.service"].links
	if len(links) != 1 || links[0].To != nezha.ID || links[0].Attrs["server_name"] != "nezha.example.org" {
		t.Errorf("nginx must point at the container itself: %+v", links)
	}

	// Docker stops answering: its collector reports a failure and sends
	// nothing, and the units are what they were.
	h.dockerErr = errors.New("timeout")
	units, got, unitsErr, err = h.scan(scanTime.Add(time.Minute))
	if err == nil || len(got) != 0 || unitsErr != nil || len(units) != 2 {
		t.Errorf("units %v (%v), containers %v (%v)", keys(units), unitsErr, keys(got), err)
	}
}

func TestDockerIsNotStartedByLooking(t *testing.T) {
	h := newHost(t, fakeProcess{pid: 10, exe: "/bin/a", cgroup: "/system.slice/a.service"})
	h.list, h.show = "a.service loaded active running a\n", shown("a.service", "active", "running", "/etc/systemd/system/a.service")
	_, got, _, err := h.scan(scanTime)
	if err != nil || len(got) != 0 || h.calls["docker"] != 0 {
		t.Errorf("containers %v, err %v, docker asked %d times", keys(got), err, h.calls["docker"])
	}
}

func TestForwardersAreLinkedAcrossConfigFiles(t *testing.T) {
	h := newHost(t,
		fakeProcess{pid: 10, exe: "/usr/sbin/nginx", cgroup: "/system.slice/nginx.service"},
		fakeProcess{pid: 11, exe: "/usr/local/bin/xray", cgroup: "/system.slice/xray-manual.service"},
		fakeProcess{pid: 12, exe: "/usr/local/bin/realm", cgroup: "/system.slice/realm.service"},
	)
	h.ss = `tcp LISTEN 0 4096 127.0.0.1:18080 0.0.0.0:* users:(("xray",pid=11,fd=3))
tcp LISTEN 0 4096 127.0.0.1:18082 0.0.0.0:* users:(("xray",pid=11,fd=4))
`
	for _, u := range []string{"nginx", "xray-manual", "realm"} {
		h.list += u + ".service loaded active running x\n"
		h.show += shown(u+".service", "active", "running", "/etc/systemd/system/"+u+".service")
	}
	h.files["/etc/nginx/conf.d/upstreams.conf"] = "upstream pool {\n server 127.0.0.1:18082 weight=5;\n server unix:/run/x.sock;\n}\n"
	h.files["/etc/nginx/sites-enabled/default"] = "server {\n listen 80 default_server;\n location /" + secretMarker + " { proxy_pass http://pool; }\n}\n" + sampleNginxRelayConfig
	h.files["/etc/realm/a.toml"] = sampleRealmConfig
	got, _, err, _ := h.scan(scanTime)
	if err != nil {
		t.Fatal(err)
	}
	ports := map[string]bool{}
	for _, name := range []string{"nginx", "realm"} {
		for _, l := range got["service:node-1/systemd/"+name+".service"].links {
			if l.To != "service:node-1/systemd/xray-manual.service" {
				t.Errorf("unexpected target %+v", l)
			}
			ports[l.Rel+" "+l.Attrs["listen"]+" "+l.Attrs["target_port"]] = true
		}
	}
	for _, want := range []string{"proxies_to 80 18082", "proxies_to 8880 18080", "forwards_to 0.0.0.0:3433 18080"} {
		if !ports[want] {
			t.Errorf("missing link %q in %v", want, ports)
		}
	}
}

func TestAStoppedForwarderKeepsItsLinks(t *testing.T) {
	h := newHost(t, fakeProcess{pid: 11, exe: "/usr/local/bin/xray", cgroup: "/system.slice/xray.service"})
	h.ss = "tcp LISTEN 0 4096 127.0.0.1:18080 0.0.0.0:* users:((\"xray\",pid=11,fd=3))\n"
	h.files["/etc/nginx/sites-enabled/default"] = sampleNginxRelayConfig
	h.files["/etc/realm/a.toml"] = sampleRealmConfig
	describe := func(enabled string) {
		h.list = "xray.service loaded active running x\nnginx.service loaded failed failed x\nrealm.service loaded inactive dead x\n"
		h.show = shown("xray.service", "active", "running", "/etc/systemd/system/xray.service") +
			shown("nginx.service", "failed", "failed", "/usr/lib/systemd/system/nginx.service", "UnitFileState=enabled", "Type=forking", "Result=exit-code") +
			shown("realm.service", "inactive", "dead", "/usr/lib/systemd/system/realm.service", "UnitFileState="+enabled)
	}
	links := func(after time.Duration) string {
		t.Helper()
		got, _, err, _ := h.scan(scanTime.Add(after))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, name := range []string{"nginx", "realm"} {
			for _, l := range got["service:node-1/systemd/"+name+".service"].links {
				if l.To != "service:node-1/systemd/xray.service" {
					t.Errorf("unexpected target %+v", l)
				}
				out = append(out, name+" "+l.Rel+" "+l.Attrs["server_name"]+" "+l.Attrs["target_port"])
			}
		}
		return strings.Join(out, ", ")
	}

	describe("enabled")
	if got := links(0); got != "nginx proxies_to hk.example.internal 18080, realm forwards_to  18080" {
		t.Errorf("a failed nginx and a stopped realm: %q", got)
	}
	// A unit that is stopped and disabled is not listed, so nothing may point
	// from it.
	describe("disabled")
	if got := links(10 * time.Minute); got != "nginx proxies_to hk.example.internal 18080" {
		t.Errorf("realm disabled: %q", got)
	}
	// nginx started by hand is not the unit's process.
	h.start(fakeProcess{pid: 20, exe: "/usr/sbin/nginx", cgroup: "/user.slice/user-0.slice/session-1.scope"})
	if got := links(20 * time.Minute); got != "" {
		t.Errorf("nginx runs outside its unit: %q", got)
	}
}

// JSON writes a byte that is no UTF-8 as a character of three bytes, so a
// text that is cut first and made valid afterwards grows past the limit it
// was cut to, and the server refuses the batch with every service in it.
func TestATextIsMadeValidBeforeItIsCut(t *testing.T) {
	for text, want := range map[string]string{
		strings.Repeat("\xff", 300):                           "_",
		strings.Repeat("a", 200) + strings.Repeat("\xff", 90): strings.Repeat("a", 200) + "_",
		strings.Repeat("a\xff", 200):                          strings.Repeat("a_", 128),
		strings.Repeat("账", 100) + "\xe8\xb4":                 strings.Repeat("账", 85),
	} {
		raw, _ := json.Marshal(truncateString(text, 256))
		var got string
		if err := json.Unmarshal(raw, &got); err != nil || got != want {
			t.Errorf("%d bytes arrive of a text cut to 256, want %d (%v)", len(got), len(want), err)
		}
	}

	odd := strings.Repeat("a", 200) + strings.Repeat("\xff", 90)
	h := newHost(t, fakeProcess{pid: 11, exe: "/usr/local/bin/xray", cgroup: "/system.slice/xray.service"},
		fakeProcess{pid: 12, exe: "/opt/app", cgroup: "/system.slice/" + odd + ".service"})
	h.ss = "tcp LISTEN 0 4096 127.0.0.1:18080 0.0.0.0:* users:((\"xray\",pid=11,fd=3))\n"
	h.files["/etc/nginx/sites-enabled/default"] = "server {\n listen " + odd + ":443 ssl;\n server_name " + odd + ";\n location / { proxy_pass http://127.0.0.1:18080; }\n}\n"
	h.list = "xray.service loaded active running x\nnginx.service loaded failed failed x\n" + odd + ".service loaded active running x\n"
	h.show = shown("xray.service", "active", "running", "/etc/systemd/system/xray.service") +
		shown("nginx.service", "failed", "failed", "/usr/lib/systemd/system/nginx.service", "UnitFileState=enabled") +
		shown(odd+".service", "active", "running", "/etc/systemd/system/odd.service")
	h.docker = `[{"Id":"` + strings.Repeat("01", 32) + `","Names":["/` + odd + `"],"Image":"` + odd + `","State":"running","Status":"Up","Labels":{"org.latticenet.service.owner":"` + odd + `"}}]`
	h.start(fakeProcess{pid: 9, exe: "/usr/bin/dockerd", cgroup: "/system.slice/docker.service"})
	units, containers, unitsErr, err := h.scan(scanTime) // which checks both batches the way the server does
	if unitsErr != nil || err != nil {
		t.Fatal(unitsErr, err)
	}
	links := units["service:node-1/systemd/nginx.service"].links
	if len(links) != 1 || len(links[0].Attrs["server_name"]) < 200 || len(links[0].Attrs["listen"]) < 200 || len(units) != 3 || len(containers) != 1 {
		t.Errorf("links %+v, %d units, %d containers", links, len(units), len(containers))
	}
}

func hashOf(t *testing.T, h *host, at time.Time) string {
	t.Helper()
	h.sync()
	batch, err := h.units.Collect(context.Background(), "node-1", at, NewCommandCache(h.run))
	if err != nil {
		t.Fatal(err)
	}
	assertValidGraphBatch(t, batch)
	hash, err := CanonicalHash(batch)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestAnOddHostDoesNotGetItsBatchRefused(t *testing.T) {
	h := newHost(t, fakeProcess{pid: 5, exe: "/tmp/" + strings.Repeat("\xff", 120), cgroup: "/user.slice/user-0.slice/session-1.scope"},
		fakeProcess{pid: 6, exe: "/tmp/" + strings.Repeat("账", 80), cgroup: "/user.slice/user-0.slice/session-1.scope"},
		fakeProcess{pid: 9, exe: "/usr/bin/dockerd", cgroup: "/system.slice/docker.service"})
	for i := range 700 {
		state, sub := "inactive", "dead"
		if i >= 600 {
			state, sub = "failed", "failed"
		}
		name := fmt.Sprintf("job@%d.service", i)
		h.list += name + " loaded " + state + " " + sub + " x\n"
		h.show += shown(name, state, sub, "/etc/systemd/system/job@.service")
	}
	var list []string
	for i := range 700 {
		state := "exited"
		if i >= 600 {
			state = "running"
		}
		list = append(list, fmt.Sprintf(`{"Id":"%064d","Names":["/c%d"],"State":"%s","Status":"x"}`, i, i, state))
	}
	h.docker = "[" + strings.Join(list, ",") + "]"
	units, containers, unitsErr, err := h.scan(scanTime)
	if unitsErr != nil || err != nil {
		t.Fatal(unitsErr, err)
	}
	if len(units) != maxServices || len(containers) != maxServices {
		t.Errorf("got %d units and %d containers", len(units), len(containers))
	}
	for i := 600; i < 700; i++ {
		if units[fmt.Sprintf("service:node-1/systemd/job@%d.service", i)].ID == "" || containers[fmt.Sprintf("service:node-1/container/c%d", i)].ID == "" {
			t.Fatalf("number %d failed or runs and was cut in favour of a stopped one", i)
		}
	}

	var low, high []socket
	for port := 1; port < 2000; port += 2 {
		s := socket{"tcp", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff%enp0s31f6abcdefg", 20000 + port}
		low, high = append(low, s), append(high, s)
	}
	full := newListenSet(low, high)
	half := newListenSet(low[:maxListenRanges/2], high)
	for _, l := range []listenSet{full, half} {
		if raw, _ := json.Marshal(l); len(raw) > 16<<10 || !l.Truncated || len(l.Ports)+len(l.HighUDP) != maxListenRanges {
			t.Errorf("%d bytes, truncated %v, %d + %d ranges", len(raw), l.Truncated, len(l.Ports), len(l.HighUDP))
		}
	}
}

func TestAStoppedServiceStaysListedAsStopped(t *testing.T) {
	h := newHost(t, fakeProcess{pid: 10, exe: "/usr/sbin/nginx", cgroup: "/system.slice/nginx.service"},
		fakeProcess{pid: 11, exe: "/opt/orphan", cgroup: "/system.slice/orphan.service"})
	h.ss = "tcp LISTEN 0 4096 0.0.0.0:6666 0.0.0.0:* users:((\"orphan\",pid=11,fd=3))\n"
	nginx := func(active, sub string) {
		h.list = "nginx.service loaded " + active + " " + sub + " x\norphan.service not-found active running orphan.service\n"
		h.show = shown("nginx.service", active, sub, "/usr/lib/systemd/system/nginx.service", "UnitFileState=enabled", "Type=forking") +
			shown("orphan.service", "active", "running", "", "LoadState=not-found")
	}
	nginx("active", "running")
	got, _, err, _ := h.scan(scanTime)
	if err != nil || got["service:node-1/systemd/nginx.service"].state.Active != "active" {
		t.Fatal(got, err)
	}
	if o := got["service:node-1/systemd/orphan.service"]; fmt.Sprint(o.listen.Ports) != "[tcp/0.0.0.0:6666]" || o.spec.Origin != "" {
		t.Errorf("a unit that outlived its file: %+v", o)
	}

	nginx("inactive", "dead")
	if err := os.RemoveAll(filepath.Join(h.proc, "10")); err != nil {
		t.Fatal(err)
	}
	got, _, err, _ = h.scan(scanTime.Add(time.Minute))
	if s, ok := got["service:node-1/systemd/nginx.service"]; err != nil || !ok || s.state.Active != "inactive" {
		t.Errorf("after systemctl stop: %+v, err %v", s, err)
	}
}

func TestAFailedCommandIsNotAnEmptyHost(t *testing.T) {
	for _, command := range []string{"ss", "list-units", "list-unit-files", "show"} {
		h := newHost(t, fakeProcess{pid: 10, exe: "/bin/a", cgroup: "/system.slice/a.service"})
		h.list, h.show = "a.service loaded active running a\n", shown("a.service", "active", "running", "/etc/systemd/system/a.service")
		h.fail[command] = errors.New("timeout")
		if _, _, err, _ := h.scan(scanTime); err == nil {
			t.Errorf("%s failed and the collector reported success", command)
		}
		delete(h.fail, command)
		if got, _, err, _ := h.scan(scanTime.Add(time.Minute)); err != nil || len(got) != 1 {
			t.Errorf("after %s recovered: %v, %v", command, keys(got), err)
		}
	}
}

func TestAHostWithoutSystemdStillListsProcesses(t *testing.T) {
	h := newHost(t, fakeProcess{pid: 10, exe: "/usr/sbin/dropbear", cgroup: "/"})
	h.fail["list-units"] = &exec.Error{Name: "systemctl", Err: exec.ErrNotFound}
	got, _, err, _ := h.scan(scanTime)
	if _, ok := got["service:node-1/process/0/dropbear"]; err != nil || !ok {
		t.Errorf("got %v, err %v", keys(got), err)
	}
}

func TestAnUnchangedHostHasOneHash(t *testing.T) {
	shell := "/user.slice/user-0.slice/session-1.scope"
	h := newHost(t,
		fakeProcess{pid: 10, exe: "/usr/sbin/nginx", cgroup: "/system.slice/nginx.service"},
		fakeProcess{pid: 11, exe: "/bin/a", cgroup: "/system.slice/a.service"},
		fakeProcess{pid: 12, exe: "/bin/b", cgroup: "/system.slice/b.service"},
		fakeProcess{pid: 20, exe: "/bin/bash", cgroup: shell},
	)
	h.ss = `tcp LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:* users:(("a",pid=11,fd=3))
tcp LISTEN 0 4096 [::1]:8080 [::]:* users:(("b",pid=12,fd=3))
`
	h.files["/etc/nginx/conf.d/x.conf"] = "server {\n listen 80;\n location / { proxy_pass http://127.0.0.1:8080; }\n}\n"
	describe := func(restarts int) {
		h.list, h.show = "", ""
		for _, u := range []string{"nginx", "a", "b"} {
			h.list += u + ".service loaded active running x\n"
			h.show += shown(u+".service", "active", "running", "/etc/systemd/system/"+u+".service")
		}
		h.list += "loop.service loaded activating auto-restart x\n"
		h.show += shown("loop.service", "activating", "auto-restart", "/etc/systemd/system/loop.service", "NRestarts="+strconv.Itoa(restarts))
	}
	describe(140084)
	want := hashOf(t, h, scanTime)
	for i := 1; i <= 30; i++ {
		describe(140084 + 6*i)
		h.start(fakeProcess{pid: 100 + i, exe: "/usr/bin/ls", cgroup: shell}) // a new command each minute
		if i > 1 {
			if err := os.RemoveAll(filepath.Join(h.proc, strconv.Itoa(99+i))); err != nil {
				t.Fatal(err)
			}
		}
		if got := hashOf(t, h, scanTime.Add(time.Duration(i)*time.Minute)); got != want {
			t.Fatalf("scan %d has another hash, though nothing worth reporting changed", i)
		}
	}

	h.ss += "tcp LISTEN 0 4096 0.0.0.0:9009 0.0.0.0:* users:((\"croc\",pid=200,fd=3))\n"
	h.start(fakeProcess{pid: 200, exe: "/usr/bin/croc", cgroup: shell})
	if hashOf(t, h, scanTime.Add(31*time.Minute)) == want {
		t.Error("a loose process that opens a port must be reported at once")
	}
}

func TestAClockSetBackDoesNotFreezeTheState(t *testing.T) {
	h := newHost(t, fakeProcess{pid: 10, exe: "/bin/a", cgroup: "/system.slice/a.service"})
	h.list, h.show = "a.service loaded active running a\n", shown("a.service", "active", "running", "/etc/systemd/system/a.service")
	h.scan(scanTime)
	h.scan(scanTime.Add(-3 * time.Hour))
	if h.calls["show"] != 2 {
		t.Errorf("systemctl show ran %d times, want 2", h.calls["show"])
	}
}

func TestWhatDockerDoesNotKnowIsStillListed(t *testing.T) {
	id := strings.Repeat("cd", 32)
	h := newHost(t,
		fakeProcess{pid: 1, exe: "/usr/lib/systemd/systemd", cgroup: "/init.scope"},
		fakeProcess{pid: 10, exe: "/usr/sbin/sshd", cgroup: "/system.slice/ssh.service"},
		fakeProcess{pid: 11, exe: "/app/web", cgroup: "/machine.slice/libpod-" + id + ".scope"},
	)
	h.ss = `tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("systemd",pid=1,fd=60),("sshd",pid=10,fd=3))
tcp LISTEN 0 4096 0.0.0.0:9090 0.0.0.0:* users:(("systemd",pid=1,fd=61))
tcp LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("web",pid=11,fd=3))
`
	h.list, h.show = "ssh.service loaded active running a\n", shown("ssh.service", "active", "running", "/usr/lib/systemd/system/ssh.service")
	units, containers, err, containersErr := h.scan(scanTime)
	if err != nil || containersErr != nil {
		t.Fatal(err, containersErr)
	}
	for id, want := range map[string]string{"ssh.service": "[tcp/0.0.0.0:22]", "init.scope": "[tcp/0.0.0.0:9090]"} {
		if got := fmt.Sprint(units["service:node-1/systemd/"+id].listen.Ports); got != want {
			t.Errorf("%s listens on %s, want %s", id, got, want)
		}
	}
	if c := containers["service:node-1/container/cdcdcdcdcdcd"]; fmt.Sprint(c.listen.Ports) != "[tcp/0.0.0.0:8443]" || c.Labels["exe"] != "web" {
		t.Errorf("podman container: %+v", c)
	}
}

func TestDeadReplicasShow(t *testing.T) {
	g := containerGroup{members: []DockerContainerSummary{
		{State: "running", Status: "Up 2 days"}, {State: "exited", Status: "Exited (137) 1 hour ago"}, {State: "exited", Status: "Exited (137) 1 hour ago"}}}
	if got, want := g.state(), (serviceState{Active: "active", Sub: "running", Result: "exit-code", ExitCode: 137, Count: 1, Replicas: 3}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestAStoppedDockerDoesNotReadAsNoContainers(t *testing.T) {
	unit := fakeProcess{pid: 10, exe: "/bin/a", cgroup: "/system.slice/a.service"}
	daemon := fakeProcess{pid: 11, exe: "/usr/bin/dockerd", cgroup: "/system.slice/docker.service"}
	start := func(processes ...fakeProcess) *host {
		h := newHost(t, processes...)
		h.docker = `[{"Id":"` + strings.Repeat("01", 32) + `","Names":["/web"],"State":"running","Status":"Up"}]`
		h.list, h.show = "a.service loaded active running a\n", shown("a.service", "active", "running", "/etc/systemd/system/a.service")
		return h
	}

	h := start(unit, daemon)
	if _, got, _, err := h.scan(scanTime); err != nil || len(got) != 1 {
		t.Fatal(keys(got), err)
	}
	if err := os.RemoveAll(filepath.Join(h.proc, "11")); err != nil {
		t.Fatal(err)
	}
	if units, _, unitsErr, err := h.scan(scanTime.Add(time.Minute)); err == nil || unitsErr != nil || len(units) != 1 {
		t.Errorf("Docker died: containers err %v, units %v (%v)", err, keys(units), unitsErr)
	}
	h.start(daemon)
	if _, got, _, err := h.scan(scanTime.Add(2 * time.Minute)); err != nil || len(got) != 1 {
		t.Errorf("Docker came back: %v, %v", keys(got), err)
	}

	h = start(unit) // the agent restarted while Docker was down
	h.write("containers/"+strings.Repeat("01", 32)+"/config.v2.json", "{}")
	if _, _, _, err := h.scan(scanTime); err == nil {
		t.Error("containers on disk and no daemon must not report an empty host")
	}
}

// dockerAgo words an age the way Docker does in the Status of a container.
func dockerAgo(d time.Duration) string {
	if seconds := int(d.Seconds()); seconds < 1 {
		return "Less than a second"
	} else if seconds == 1 {
		return "1 second"
	} else if seconds < 60 {
		return fmt.Sprintf("%d seconds", seconds)
	} else if minutes := int(d.Minutes()); minutes == 1 {
		return "About a minute"
	} else if minutes < 60 {
		return fmt.Sprintf("%d minutes", minutes)
	} else if hours := int(d.Hours() + 0.5); hours == 1 {
		return "About an hour"
	} else if hours < 48 {
		return fmt.Sprintf("%d hours", hours)
	} else if hours < 24*7*2 {
		return fmt.Sprintf("%d days", hours/24)
	} else if hours < 24*30*2 {
		return fmt.Sprintf("%d weeks", hours/24/7)
	} else if hours < 24*365*2 {
		return fmt.Sprintf("%d months", hours/24/30)
	}
	return fmt.Sprintf("%d years", int(d.Hours())/24/365)
}

// exit is a container for the tests of exit times.
type exit struct {
	name, status string
	at           time.Time // when it went down, for a status worded by dockerAgo
}

// exitHost is a host with Docker. list sets the containers as Docker words
// them at a moment; scan returns the containers batch and its hash.
func exitHost(t *testing.T) (list func(at time.Time, containers ...exit), scan func(at time.Time) (map[string]service, string)) {
	h := newHost(t, fakeProcess{pid: 9, exe: "/usr/bin/dockerd", cgroup: "/system.slice/docker.service"})
	list = func(at time.Time, containers ...exit) {
		var out []string
		for i, c := range containers {
			state, status, labels := "exited", c.status, ""
			if !c.at.IsZero() {
				status = "Exited (0) " + dockerAgo(at.Sub(c.at)) + " ago"
			}
			if strings.HasPrefix(status, "Up") {
				state = "running"
			}
			if project, service, ok := strings.Cut(c.name, "/"); ok {
				labels = fmt.Sprintf(`,"Labels":{"com.docker.compose.project":"%s","com.docker.compose.service":"%s"}`, project, service)
			}
			out = append(out, fmt.Sprintf(`{"Id":"%064d","Names":["/%s-%d"],"State":"%s","Status":"%s"%s}`, i, strings.ReplaceAll(c.name, "/", "-"), i, state, status, labels))
		}
		h.docker = "[" + strings.Join(out, ",") + "]"
	}
	scan = func(at time.Time) (map[string]service, string) {
		t.Helper()
		batch, err := ContainersCollector{Roster: h.roster}.Collect(context.Background(), "node-1", at, NewCommandCache(h.run))
		if err != nil {
			t.Fatal(err)
		}
		hash, err := CanonicalHash(batch)
		if err != nil {
			t.Fatal(err)
		}
		return services(t, batch), hash
	}
	return list, scan
}

func TestAnExitedContainerSaysSinceWhen(t *testing.T) {
	list, scan := exitHost(t)

	// Thirty days of scans, with exits of every age the text has a unit for.
	exits := []exit{
		{name: "seconds", at: scanTime.Add(-5 * time.Second)}, {name: "minutes", at: scanTime.Add(-90 * time.Second)},
		{name: "hours", at: scanTime.Add(-100 * time.Minute)}, {name: "days", at: scanTime.Add(-71 * time.Hour)},
		{name: "weeks", at: scanTime.Add(-20 * 24 * time.Hour)}, {name: "months", at: scanTime.Add(-200 * 24 * time.Hour)},
		{name: "years", at: scanTime.Add(-800 * 24 * time.Hour)},
		{name: "stack/web", at: scanTime.Add(-20 * 24 * time.Hour)}, {name: "stack/web", at: scanTime.Add(-50 * time.Hour)},
		{name: "half/web", at: scanTime.Add(-50 * time.Hour)}, {name: "half/web", status: "Up 3 days"},
		{name: "foreign", status: "Beendet (0) vor 3 Wochen"}, {name: "endless", status: "Exited (0) 99999999999 years ago"}, {name: "blank"},
	}
	list(scanTime, exits...)
	first, want := scan(scanTime)
	for id, since := range map[string]string{
		"container/seconds-0": "2026-12-22T12:00:05Z", "container/minutes-1": "2026-12-22T11:59:10Z", "container/hours-2": "2026-12-22T10:30:10Z",
		"container/days-3": "2026-12-20T12:30:10Z", "container/weeks-4": "2026-12-08T12:30:10Z", "container/months-5": "2026-06-25T12:30:10Z",
		"container/years-6":    "2024-12-22T12:30:10Z",
		"compose/stack/web":    "2026-12-20T12:30:10Z", // the replica that went down last
		"compose/half/web":     "",                     // one replica still runs
		"container/foreign-11": "", "container/endless-12": "", "container/blank-13": "",
	} {
		if s, ok := first["service:node-1/"+id]; !ok || s.state.Since != since {
			t.Errorf("%s: since %q, want %q", id, s.state.Since, since)
		}
	}
	for i, at := 0, scanTime; at.Before(scanTime.Add(30 * 24 * time.Hour)); i, at = i+1, at.Add(17*time.Minute) {
		// Docker answers some seconds into the cycle, never the same number.
		list(at.Add(time.Duration(i*7%10)*time.Second), exits...)
		if _, hash := scan(at); hash != want {
			t.Fatalf("the scan at %s has another hash", at)
		}
	}

	// One of them ran again and went down between two scans.
	at := scanTime.Add(30 * 24 * time.Hour)
	exits[4].at = at.Add(-20 * time.Second)
	list(at, exits...)
	if got, _ := scan(at); got["service:node-1/container/weeks-4"].state.Since != "2027-01-21T11:59:50Z" || got["service:node-1/container/days-3"].state.Since != "2026-12-20T12:30:10Z" {
		t.Errorf("a newer exit: %q, and the one next to it %q", got["service:node-1/container/weeks-4"].state.Since, got["service:node-1/container/days-3"].state.Since)
	}
	// Another was seen running in between.
	exits[5] = exit{name: "months", status: "Up 2 minutes"}
	list(at.Add(time.Minute), exits...)
	if got, _ := scan(at.Add(time.Minute)); got["service:node-1/container/months-5"].state.Since != "" {
		t.Error("a running container has no exit")
	}
	exits[5] = exit{name: "months", status: "Exited (1) 40 seconds ago"}
	list(at.Add(2*time.Minute), exits...)
	if got, _ := scan(at.Add(2 * time.Minute)); got["service:node-1/container/months-5"].state.Since != "2027-01-21T12:01:30Z" {
		t.Errorf("after it ran again: %q", got["service:node-1/container/months-5"].state.Since)
	}
}

// Docker words the age some seconds after the scan began. A text written late
// in one cycle and early in the next must not read as a second exit.
func TestOneExitIsNotReadAsTwo(t *testing.T) {
	list, scan := exitHost(t)
	at := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC).Add(-2 * time.Second)
	down := exit{name: "job", at: at.Add(-50 * time.Second)}
	list(at.Add(9*time.Second), down) // "59 seconds ago"
	first, _ := scan(at)
	list(at.Add(65*time.Second), down) // "About a minute ago", five seconds before it would say two
	second, _ := scan(at.Add(65 * time.Second))
	if a, b := first["service:node-1/container/job-0"].state.Since, second["service:node-1/container/job-0"].state.Since; a != "2027-02-28T23:59:09Z" || b != a {
		t.Errorf("since %q, then %q", a, b)
	}
}

// Whatever the age, a container the agent sees for the first time, as right
// after its own restart, is not dated before its exit.
func TestAnExitSeenForTheFirstTimeIsNotDatedBeforeItHappened(t *testing.T) {
	for _, late := range []time.Duration{0, 9 * time.Second} {
		list, scan := exitHost(t)
		var exits []exit
		for age := 400 * time.Millisecond; age < 900*24*time.Hour; age = age*107/100 + 700*time.Millisecond {
			exits = append(exits, exit{name: "job", at: scanTime.Add(-age)})
		}
		list(scanTime.Add(late), exits...)
		got, _ := scan(scanTime)
		for i, e := range exits {
			since, err := time.Parse(time.RFC3339, got[fmt.Sprintf("service:node-1/container/job-%d", i)].state.Since)
			if err != nil || since.Before(e.at) || since.After(scanTime.Add(time.Minute)) {
				t.Errorf("down since %s, and it went down at %s, %s before the scan (%v)", since, e.at, scanTime.Sub(e.at), err)
			}
		}
	}
}

func TestABatchStaysBelowTheServersBodyLimit(t *testing.T) {
	b := newServiceBatch("node-1", "units", scanTime)
	var sockets []socket
	for port := 1; port < 2*maxListenRanges; port += 2 {
		sockets = append(sockets, socket{"tcp", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff", 20000 + port})
	}
	for i := range maxServices {
		name := fmt.Sprintf("s%d.service", i)
		b.add(serviceID("node-1", "systemd", name), name, map[string]string{}, serviceSpec{}, serviceState{Active: "active"}, newListenSet(sockets, nil))
	}
	batch, err := b.batch()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(batch)
	got := services(t, batch)
	first, last := got["service:node-1/systemd/s0.service"].listen, got[fmt.Sprintf("service:node-1/systemd/s%d.service", maxServices-1)].listen
	if len(raw) > 2<<20 || len(got) != maxServices || len(first.Ports) != maxListenRanges || len(last.Ports) != 0 || !last.Truncated {
		t.Errorf("%d bytes, %d services, first %d ports, last %+v", len(raw), len(got), len(first.Ports), last)
	}
}

func TestTruncatedPublishedPortsAreUnknown(t *testing.T) {
	b := newServiceBatch("node-1", "containers", scanTime)
	var sockets []socket
	for i := range maxListenRanges {
		sockets = append(sockets, socket{"tcp", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff", 20000 + 2*i})
	}
	listen := newListenSet(sockets, nil)
	listen.Published = listen.Ports
	for i := range 80 {
		name := strconv.Itoa(i)
		b.add(serviceID("node-1", "container", name), name, nil, serviceSpec{}, serviceState{}, listen)
	}
	batch, err := b.batch()
	if err != nil {
		t.Fatal(err)
	}
	got := services(t, batch)
	for _, name := range []string{"0", "79"} {
		l := got[serviceID("node-1", "container", name)].listen
		if !l.Truncated || l.Published != nil || (len(l.Ports) == 0) != (name == "79") {
			t.Errorf("container %s: %d ports, published %#v, cut %v", name, len(l.Ports), l.Published, l.Truncated)
		}
	}
}

func TestConnectsToOnlyFromLoopbackClients(t *testing.T) {
	h := newHost(t,
		fakeProcess{pid: 10, exe: "/bin/client", cgroup: "/system.slice/client.service"},
		fakeProcess{pid: 11, exe: "/bin/api", cgroup: "/system.slice/api.service"},
	)
	for _, name := range []string{"client", "api"} {
		h.list += name + ".service loaded active running x\n"
		h.show += shown(name+".service", "active", "running", "/etc/systemd/system/"+name+".service")
	}
	h.ss = `tcp LISTEN 0 128 0.0.0.0:7001 *:* users:(("api",pid=11,fd=4))
tcp LISTEN 0 128 [::1]:7002 *:* users:(("api",pid=11,fd=5))
tcp LISTEN 0 128 127.0.0.1:7003 *:* users:(("api",pid=11,fd=6))
tcp LISTEN 0 128 192.0.2.10:7004 *:* users:(("api",pid=11,fd=7))
udp UNCONN 0 0 *:7005 *:* users:(("api",pid=11,fd=8))
`
	h.established = `0 0 127.0.0.2:41000 127.0.0.1:7001 users:(("client",pid=10,fd=3))
0 0 127.0.0.1:7001 127.0.0.2:41000 users:(("api",pid=11,fd=11))
0 0 127.0.0.1:41001 127.0.0.1:7001 users:(("client",pid=10,fd=4))
ESTAB 0 0 [::1]:41002 [::1]:7002 users:(("client",pid=10,fd=5))
0 0 127.0.0.1:41003 127.0.0.1:7003 users:(("api",pid=11,fd=12))
0 0 127.0.0.1:41004 127.0.0.1:7003 users:(("other",pid=1000,fd=3))
0 0 192.0.2.10:41005 127.0.0.1:7003 users:(("client",pid=10,fd=6))
0 0 127.0.0.1:41006 192.0.2.10:7003 users:(("client",pid=10,fd=7))
0 0 127.0.0.1:41007 127.0.0.1:7004 users:(("client",pid=10,fd=8))
0 0 127.0.0.1:41008 127.0.0.1:7005 users:(("client",pid=10,fd=9))
`
	const client, api = "service:node-1/systemd/client.service", "service:node-1/systemd/api.service"
	units, _, err, _ := h.scan(scanTime)
	if err != nil || len(units[client].links) != 2 || len(units[api].links) != 0 || h.calls["established"] != 1 {
		t.Fatalf("got %v %v, calls %v: %v", units[client].links, units[api].links, h.calls, err)
	}
	for i, l := range units[client].links {
		if l.Rel != "connects_to" || l.To != api || len(l.Attrs) != 1 || l.Attrs["target_port"] != strconv.Itoa(7001+i) {
			t.Errorf("unexpected link: %+v", l)
		}
	}
	if h.calls["fallback"] != 0 {
		t.Error("unfiltered ss ran without a filter error")
	}
	want := hashOf(t, h, scanTime)
	h.fail["established"] = errors.New("unsupported filter")
	if got := hashOf(t, h, scanTime.Add(time.Minute)); got != want || h.calls["fallback"] != 1 {
		t.Error("older ss should fall back to unfiltered output")
	}
	h.established = ""
	if got := hashOf(t, h, scanTime.Add(5*time.Minute)); got != want {
		t.Error("short gap changed the hash")
	}
	h.fail["fallback"] = errors.New("ss failed")
	units, _, err, _ = h.scan(scanTime.Add(6 * time.Minute))
	if err != nil || len(units) != 2 || len(units[client].links) != 0 {
		t.Fatalf("failed established scan: %+v %v", units, err)
	}
}
