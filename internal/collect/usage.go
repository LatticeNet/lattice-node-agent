package collect

import (
	"cmp"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

const maxUsageServices = 64

// UsageSampler owns a roster separate from the fact loop. Only counter
// baselines survive a sample, keyed by cgroup rather than by compose service.
type UsageSampler struct {
	Roster            Roster
	Runner            Runner
	CgroupRoot        string
	DisableKernelNet  bool
	DisableUnits      bool
	DisableContainers bool

	last   time.Time
	net    *KernelNetSnapshot
	groups map[string]usageCounters
}

type usageCounters struct {
	cpu, io     uint64
	cpuOK, ioOK bool
}

func usageDelta(current, previous uint64) uint64 {
	return current - min(current, previous)
}

// Sample seeds the first window without sending lifetime counters.
func (s *UsageSampler) Sample(ctx context.Context, nodeID string, at time.Time) (model.UsageReport, bool) {
	elapsed := at.Sub(s.last).Seconds()
	first := s.last.IsZero()
	s.last = at
	proc := cmp.Or(s.Roster.ProcRoot, "/proc")
	r := model.UsageReport{NodeID: nodeID, CollectedAt: at.UTC(), WindowSec: int(elapsed + 0.5)}
	if !s.DisableKernelNet {
		r.KernelNet = s.kernelNet(proc)
	}
	if !s.DisableUnits || !s.DisableContainers {
		r.Services = s.services(ctx, proc, nodeID, at, elapsed)
	}
	if first || elapsed <= 0 || (r.KernelNet == nil && len(r.Services) == 0) {
		return model.UsageReport{}, false
	}
	return r, true
}

func (s *UsageSampler) kernelNet(proc string) *model.KernelNetUsage {
	prev := s.net
	s.net = nil
	snmp, err := os.ReadFile(filepath.Join(proc, "net/snmp")) // #nosec G304 -- fixed file under the agent's proc root
	if err != nil {
		return nil
	}
	netstat, err := os.ReadFile(filepath.Join(proc, "net/netstat")) // #nosec G304 -- fixed file under the agent's proc root
	if err != nil && !os.IsNotExist(err) {
		return nil
	}
	cur, err := ParseProcNetCounters(snmp, netstat)
	if err != nil {
		return nil
	}
	s.net = &cur
	if prev == nil {
		return nil
	}
	return &model.KernelNetUsage{
		UDPInErrors:     usageDelta(cur.UDPInErrors, prev.UDPInErrors),
		UDPRcvbufErrors: usageDelta(cur.UDPRcvbufErrors, prev.UDPRcvbufErrors),
		UDPSndbufErrors: usageDelta(cur.UDPSndbufErrors, prev.UDPSndbufErrors),
		TCPRetransSegs:  usageDelta(cur.TCPRetransSegs, prev.TCPRetransSegs),
		ListenOverflows: usageDelta(cur.ListenOverflows, prev.ListenOverflows),
		ListenDrops:     usageDelta(cur.ListenDrops, prev.ListenDrops),
	}
}

func (s *UsageSampler) services(ctx context.Context, proc, nodeID string, at time.Time, elapsed float64) []model.ServiceUsageSample {
	prev := s.groups
	s.groups = make(map[string]usageCounters)
	root, err := os.OpenRoot(cmp.Or(s.CgroupRoot, "/sys/fs/cgroup"))
	if err != nil {
		return nil
	}
	defer root.Close()
	if _, err := root.Stat("cgroup.controllers"); err != nil {
		return nil
	}
	processes, err := readProcesses(proc)
	if err != nil {
		return nil
	}
	view := &hostView{processes: processes, first: make(map[owner]process)}
	paths := map[owner]string{}
	for _, p := range processes {
		path := ownerCgroupPath(p.v2Path, p.owner)
		if path == "" {
			continue
		}
		if _, exists := paths[p.owner]; !exists {
			paths[p.owner] = path
			view.first[p.owner] = p
		}
	}
	cache := NewCommandCache(s.Runner)
	containers := map[string]string{}
	if !s.DisableContainers {
		list, err := s.Roster.containers(ctx, cache, view)
		if err == nil {
			for _, g := range groupContainers(nodeID, list) {
				for _, m := range g.members {
					if containerActive[m.State] == "active" {
						containers[m.ID] = g.id
					} else {
						containers[m.ID] = ""
					}
				}
			}
		} else {
			// A Docker timeout must not rename compose replicas as loose containers.
			containers = nil
		}
	}
	byKey := map[string]model.ServiceUsageSample{}
	for o, path := range paths {
		var id string
		switch {
		case o.kind == ownerUnit && !s.DisableUnits:
			id = serviceID(nodeID, "systemd", o.name)
		case o.kind == ownerUserUnit && !s.DisableUnits:
			id = serviceID(nodeID, "systemd-user", o.uid, o.name)
		case o.kind == ownerContainer && !s.DisableContainers && containers != nil:
			var known bool
			if id, known = containers[o.name]; !known {
				id = serviceID(nodeID, "container", truncateString(o.name, 12))
			}
		}
		if id == "" || ctx.Err() != nil {
			continue
		}
		key := strings.TrimPrefix(id, "service:"+nodeID+"/")
		mem, cur := readUsage(root, path)
		s.groups[path] = cur
		sample := byKey[key]
		sample.LocalKey = key
		sample.MemBytes += mem
		if old, ok := prev[path]; ok && elapsed > 0 {
			if cur.cpuOK && old.cpuOK {
				sample.CPUPercent += 100 * float64(usageDelta(cur.cpu, old.cpu)) / (elapsed * 1e6)
			}
			if cur.ioOK && old.ioOK {
				sample.IOBps += float64(usageDelta(cur.io, old.io)) / elapsed
			}
		}
		byKey[key] = sample
	}
	// Origin matters only when the cap forces a choice. Do not ask systemd
	// for a second unit list on small nodes.
	system := map[string]bool{}
	if len(byKey) > maxUsageServices && !s.DisableUnits {
		var units UnitsCollector
		if units.refresh(ctx, at, cache, view) == nil {
			for _, u := range units.units {
				key := strings.TrimPrefix(serviceID(nodeID, "systemd", u.name), "service:"+nodeID+"/")
				system[key] = u.origin == "package" || u.origin == "runtime"
			}
		}
	}
	out := make([]model.ServiceUsageSample, 0, len(byKey))
	for _, sample := range byKey {
		out = append(out, sample)
	}
	slices.SortFunc(out, func(a, b model.ServiceUsageSample) int {
		if system[a.LocalKey] != system[b.LocalKey] {
			if system[a.LocalKey] {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(b.MemBytes, a.MemBytes), cmp.Compare(a.LocalKey, b.LocalKey))
	})
	return out[:min(len(out), maxUsageServices)]
}

func ownerCgroupPath(v2Path string, o owner) string {
	if o.kind != ownerUnit && o.kind != ownerUserUnit && o.kind != ownerContainer {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(v2Path, "/"), "/")
	inUserManager := false
	for i, seg := range parts {
		if o.kind == ownerUserUnit && !inUserManager {
			inUserManager = seg == "user@"+o.uid+".service"
			continue
		}
		if (o.kind == ownerContainer && strings.Contains(seg, o.name)) ||
			((o.kind == ownerUnit || o.kind == ownerUserUnit) && seg == o.name) {
			joined := strings.Join(parts[:i+1], "/")
			if filepath.IsLocal(joined) {
				return joined
			}
			return ""
		}
	}
	return ""
}

func readUsage(root *os.Root, path string) (uint64, usageCounters) {
	read := func(file string) (string, bool) {
		data, err := root.ReadFile(filepath.Join(path, file))
		return string(data), err == nil
	}
	stat := func(file, key string) (uint64, bool) {
		data, _ := read(file)
		for line := range strings.Lines(data) {
			if value, ok := strings.CutPrefix(line, key+" "); ok {
				n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
				return n, err == nil
			}
		}
		return 0, false
	}
	anon, _ := stat("memory.stat", "anon")
	raw, _ := read("memory.swap.current")
	swap, _ := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	var c usageCounters
	c.cpu, c.cpuOK = stat("cpu.stat", "usage_usec")
	io, ok := read("io.stat")
	c.ioOK = ok
	for field := range strings.FieldsSeq(io) {
		key, value, _ := strings.Cut(field, "=")
		if key == "rbytes" || key == "wbytes" {
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				c.ioOK = false
			}
			c.io += n
		}
	}
	return anon + swap, c
}
