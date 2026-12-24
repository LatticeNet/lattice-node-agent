package collect

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func TestUsageSamplerCgroupWindows(t *testing.T) {
	const unit = "/system.slice/app.service"
	const user = "/user.slice/user@1000.service/app.slice/sync.service"
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	h := newHost(t,
		fakeProcess{1, "app", unit + "/workers/a", 0}, fakeProcess{2, "app", unit + "/workers/b", 0},
		fakeProcess{4, "sync", user + "/leaf", 1000}, fakeProcess{5, "sh", "/session.scope", 1000},
		fakeProcess{6, "dockerd", "/", 0}, fakeProcess{7, "api", "/docker/" + a + "/init.scope", 0},
		fakeProcess{8, "api", "/docker/" + b, 0}, fakeProcess{9, "db", "/docker/" + c, 0},
		fakeProcess{10, "old", "/", 0},
	)
	h.write("10/cgroup", "1:name=systemd:/v1.service\n0::/\n")
	h.docker = fmt.Sprintf(`[
		{"Id":%q,"State":"running","Labels":{"com.docker.compose.project":"p","com.docker.compose.service":"api"}},
		{"Id":%q,"State":"running","Labels":{"com.docker.compose.project":"p","com.docker.compose.service":"api"}},
		{"Id":%q,"State":"running","Names":["/db"]}]`, a, b, c)
	h.write("cg/cgroup.controllers", "memory cpu io")
	h.write("cg"+unit+"/memory.stat", "file 157286400\nanon 25165824\nanon_thp 4096\n")
	h.write("cg"+unit+"/memory.current", "182452224")
	h.write("cg"+unit+"/memory.swap.current", "3145728\n")
	h.write("cg"+unit+"/workers/memory.stat", "anon 99\n")
	h.write("cg"+user+"/memory.stat", "anon 777\n")
	for _, id := range []string{a, b, c} {
		h.write("cg/docker/"+id+"/memory.stat", "anon 500\n")
		h.write("cg/docker/"+id+"/cpu.stat", "usage_usec 300000000\n")
		h.write("cg/docker/"+id+"/io.stat", "8:0 rbytes=600 wbytes=300\n")
	}
	h.write("cg"+unit+"/cpu.stat", "usage_usec 123\n")
	h.write("cg"+unit+"/io.stat", "8:0 rbytes=0 wbytes=0\n")
	h.write("net/snmp", sampleSNMP)
	h.write("net/netstat", sampleNetstat)
	s := UsageSampler{Roster: *h.roster, CgroupRoot: filepath.Join(h.proc, "cg"), Runner: h.run}
	if _, ok := s.Sample(t.Context(), "n", scanTime); ok {
		t.Fatal("baseline posted")
	}
	h.write("net/snmp", "Tcp: RetransSegs\nTcp: 85\nUdp: InErrors RcvbufErrors SndbufErrors\nUdp: 1 132 670\n")
	h.write("net/netstat", "TcpExt: ListenOverflows ListenDrops\nTcpExt: 10 19\n")
	h.write("cg"+unit+"/cpu.stat", "usage_usec 300000123\n")
	h.write("cg"+unit+"/io.stat", "8:0 rbytes=3000 wbytes=9000 rios=90\n8:1 wbytes=3000\n")
	h.write("cg/docker/"+a+"/cpu.stat", "usage_usec 1\n")
	h.write("cg/docker/"+a+"/io.stat", "8:0 rbytes=2 wbytes=3\n")
	h.write("cg/docker/"+b+"/cpu.stat", "usage_usec 450000000\n")
	h.write("cg/docker/"+b+"/io.stat", "8:0 rbytes=900 wbytes=600\n")
	end := scanTime.Add(5 * time.Minute)
	r, ok := s.Sample(t.Context(), "n", end)
	wantNet := model.KernelNetUsage{UDPInErrors: 0, UDPRcvbufErrors: 12, UDPSndbufErrors: 4, TCPRetransSegs: 43, ListenOverflows: 3}
	if !ok || r.NodeID != "n" || r.WindowSec != 300 || !r.CollectedAt.Equal(end) || r.KernelNet == nil || *r.KernelNet != wantNet {
		t.Fatalf("report %+v net %+v", r, r.KernelNet)
	}
	want := []model.ServiceUsageSample{
		{LocalKey: "systemd/app.service", MemBytes: 27 << 20, CPUPercent: 100, IOBps: 50},
		{LocalKey: "compose/p/api", MemBytes: 1000, CPUPercent: 50, IOBps: 2},
		{LocalKey: "systemd-user/1000/sync.service", MemBytes: 777},
		{LocalKey: "container/db", MemBytes: 500},
	}
	if len(r.Services) != len(want) {
		t.Fatalf("services %+v", r.Services)
	}
	for i, sample := range want {
		if r.Services[i] != sample {
			t.Errorf("got %+v want %+v", r.Services[i], sample)
		}
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), secretMarker) || strings.Count(string(raw), `"io_bps"`) != 2 {
		t.Fatalf("unexpected wire payload %s", raw)
	}
	s.DisableKernelNet, s.DisableContainers = true, true
	r, ok = s.Sample(t.Context(), "n", end.Add(5*time.Minute))
	if !ok || r.KernelNet != nil || len(r.Services) != 2 || r.Services[0].CPUPercent != 0 {
		t.Fatalf("veto or idle window: %+v", r)
	}
}

func TestUsageSamplerCapAndCgroupV2Gate(t *testing.T) {
	h := newHost(t)
	for i := 0; i < 65; i++ {
		name := fmt.Sprintf("job-%02d.service", i)
		origin := "/etc/systemd/system/"
		mem := i + 1
		if i == 64 {
			name = "systemd-logind.service"
			origin = "/usr/lib/systemd/system/"
			mem = 100000
		}
		h.start(fakeProcess{i + 1, "worker", "/system.slice/" + name, 0})
		h.list += name + " loaded active running\n"
		h.show += shown(name, "active", "running", origin+name)
		h.write("cg/system.slice/"+name+"/memory.stat", fmt.Sprintf("anon %d\n", mem))
	}
	s := UsageSampler{Roster: *h.roster, Runner: h.run, CgroupRoot: filepath.Join(h.proc, "cg"), DisableKernelNet: true}
	s.Sample(t.Context(), "n", scanTime)
	if _, ok := s.Sample(t.Context(), "n", scanTime.Add(5*time.Minute)); ok {
		t.Fatal("reported without cgroup.controllers")
	}
	h.write("cg/cgroup.controllers", "memory")
	r, ok := s.Sample(t.Context(), "n", scanTime.Add(10*time.Minute))
	if !ok || len(r.Services) != 64 || r.Services[0].LocalKey != "systemd/job-63.service" || r.Services[63].LocalKey != "systemd/job-00.service" {
		t.Fatalf("priority order: %+v", r.Services)
	}
}
