package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

const (
	rosterCadence = 60 * time.Second
	rosterTTL     = 300 * time.Second
	// unitRefresh bounds how old systemd's answer may be while the set of
	// running units looks unchanged. A unit that fails between two scans
	// without ever holding a process is found this way.
	unitRefresh = 5 * time.Minute

	unitProperties = "Id,ActiveState,SubState,Result,UnitFileState,NRestarts,FragmentPath,MainPID,ActiveEnterTimestamp,Type"
)

// UnitsCollector reports every systemd service that runs, has failed, or was
// installed by hand, every user service that runs, and the processes that
// belong to neither a unit nor a container.
type UnitsCollector struct {
	Roster *Roster
	Fronts FrontConfigs

	units    []unitStatus
	seen     string
	queried  time.Time
	interval time.Duration // tests only
}

type unitStatus struct {
	name, origin, enabled, typ string
	active, sub, result, since string
	restarts, mainPID          int
}

// serviceSpec, serviceState and listenSet are the three facts of a service.
type serviceSpec struct {
	Supervisor string `json:"supervisor"`
	Origin     string `json:"origin,omitempty"`
	Enabled    string `json:"enabled,omitempty"`
	Type       string `json:"type,omitempty"`
}

type serviceState struct {
	Active   string `json:"active"` // systemd's words, for containers too
	Sub      string `json:"sub"`
	Result   string `json:"result,omitempty"`
	Restarts int    `json:"restarts,omitempty"`
	Since    string `json:"since,omitempty"`
	Count    int    `json:"count,omitempty"`
	ExitCode int    `json:"exit_code,omitempty"`
}

func (c *UnitsCollector) Name() string { return "units" }

func (c *UnitsCollector) Cadence() time.Duration {
	if c.interval > 0 {
		return c.interval
	}
	return rosterCadence
}

func (c *UnitsCollector) TTL() time.Duration { return rosterTTL }

func (c *UnitsCollector) Collect(ctx context.Context, nodeID string, at time.Time, cache *CommandCache) (model.FactBatch, error) {
	view, err := c.Roster.view(ctx, at, cache)
	if err != nil {
		return model.FactBatch{}, err
	}
	if err := c.refresh(ctx, at, cache, view); err != nil {
		return model.FactBatch{}, err
	}

	exeOf := map[int]string{}
	first := map[owner]string{}
	count := map[owner]int{}
	for _, p := range view.processes {
		exeOf[p.pid] = p.exe
		if count[p.owner]++; count[p.owner] == 1 {
			first[p.owner] = p.exe
		}
	}

	b := newServiceBatch(nodeID, c.Name(), at)
	for _, u := range c.units {
		if !u.reported() {
			continue
		}
		o := owner{kind: ownerUnit, name: u.name}
		exe := exeOf[u.mainPID]
		if exe == "" {
			exe = first[o]
		}
		b.add(serviceID(nodeID, "systemd", u.name), u.name,
			map[string]string{"supervisor": "systemd", "unit": u.name, "origin": u.origin, "exe": exe},
			serviceSpec{Supervisor: "systemd", Origin: u.origin, Enabled: u.enabled, Type: u.typ},
			serviceState{Active: u.active, Sub: u.sub, Result: u.result, Restarts: u.restarts, Since: u.since},
			view.listening(o))
	}
	for o, exe := range first {
		switch o.kind {
		case ownerUserUnit:
			b.add(serviceID(nodeID, "systemd-user", o.uid, o.name), o.name,
				map[string]string{"supervisor": "systemd-user", "unit": o.name, "uid": o.uid, "exe": exe},
				serviceSpec{Supervisor: "systemd-user"},
				serviceState{Active: "active", Sub: "running"},
				view.listening(o))
		case ownerProcess:
			b.add(serviceID(nodeID, "process", o.uid, o.name), o.name,
				map[string]string{"supervisor": "process", "uid": o.uid, "exe": o.name},
				serviceSpec{Supervisor: "process"},
				serviceState{Active: "active", Sub: "session", Count: count[o]},
				view.listening(o))
		}
	}

	// Docker being unreadable costs the links into containers, not the units.
	containers, _ := c.Roster.containers(ctx, cache, view)
	b.edges = append(b.edges, c.Fronts.edges(nodeID, view, groupContainers(nodeID, containers))...)
	return b.batch()
}

// refresh asks systemd again when a unit appeared, vanished or got a new first
// process since the last answer, and at least every unitRefresh.
func (c *UnitsCollector) refresh(ctx context.Context, at time.Time, cache *CommandCache, view *hostView) error {
	first := map[string]int{}
	for _, p := range view.processes {
		if _, ok := first[p.owner.name]; !ok && p.owner.kind == ownerUnit {
			first[p.owner.name] = p.pid
		}
	}
	running := make([]string, 0, len(first))
	for name, pid := range first {
		running = append(running, name+"="+strconv.Itoa(pid))
	}
	sort.Strings(running)
	seen := strings.Join(running, " ")
	if seen == c.seen && !c.queried.IsZero() && at.Sub(c.queried) < unitRefresh {
		return nil
	}

	list, err := cache.Run(ctx, "systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager")
	if err != nil {
		return fmt.Errorf("systemctl list-units: %w", err)
	}
	names := unitNames(list)
	if len(names) == 0 {
		return fmt.Errorf("systemctl list-units: no services listed")
	}
	// systemd 247 answers `show --type=service` with nothing, so name them.
	args := append([]string{"show", "--no-pager", "--timestamp=utc", "-p", unitProperties, "--"}, names...)
	shown, err := cache.Run(ctx, "systemctl", args...)
	if err != nil {
		return fmt.Errorf("systemctl show: %w", err)
	}
	c.units, c.seen, c.queried = parseUnits(shown), seen, at
	return nil
}

func unitNames(list []byte) []string {
	var names []string
	for _, line := range strings.Split(string(list), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasSuffix(f[0], ".service") || f[1] == "not-found" {
			continue
		}
		names = append(names, f[0])
	}
	return names
}

func parseUnits(shown []byte) []unitStatus {
	var units []unitStatus
	for _, block := range strings.Split(strings.TrimSpace(string(shown)), "\n\n") {
		p := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				p[k] = v
			}
		}
		if p["Id"] == "" {
			continue
		}
		u := unitStatus{
			name: p["Id"], origin: unitOrigin(p["FragmentPath"]), enabled: p["UnitFileState"], typ: p["Type"],
			active: p["ActiveState"], sub: p["SubState"], result: p["Result"],
		}
		if u.result == "success" {
			u.result = ""
		}
		u.restarts, _ = strconv.Atoi(p["NRestarts"])
		u.mainPID, _ = strconv.Atoi(p["MainPID"])
		if t, err := time.Parse("Mon 2006-01-02 15:04:05 MST", p["ActiveEnterTimestamp"]); err == nil {
			u.since = t.UTC().Format(time.RFC3339)
		}
		units = append(units, u)
	}
	return units
}

// unitOrigin says who installed a unit, judged by where its file lives.
func unitOrigin(fragment string) string {
	switch {
	case strings.HasPrefix(fragment, "/run/"):
		return "runtime"
	case fragment == "", strings.HasPrefix(fragment, "/usr/lib/"), strings.HasPrefix(fragment, "/lib/"):
		return "package"
	default:
		return "local"
	}
}

// reported leaves out what says nothing about the host: packages that are
// installed but not started, and one-shot jobs of the system that are done.
func (u unitStatus) reported() bool {
	return u.origin == "local" || u.active == "failed" || strings.HasPrefix(u.sub, "auto-restart") ||
		(u.active == "active" && u.sub != "exited")
}

// serviceBatch gathers the entities, edges and facts of one collector.
type serviceBatch struct {
	out   model.FactBatch
	edges []model.GraphEdge
	err   error
}

func newServiceBatch(nodeID, collector string, at time.Time) *serviceBatch {
	return &serviceBatch{out: model.FactBatch{
		NodeID: nodeID, Collector: collector, Schema: model.GraphSchemaV1,
		ObservedAt: at.UTC(), TTLSec: int(rosterTTL.Seconds()),
	}}
}

func (b *serviceBatch) add(id, name string, labels map[string]string, spec serviceSpec, state serviceState, listen listenSet) {
	for k, v := range labels {
		if v == "" {
			delete(labels, k)
		} else {
			labels[k] = truncateString(v, 256)
		}
	}
	b.out.Entities = append(b.out.Entities, model.GraphEntity{ID: id, Kind: "service", Name: truncateString(name, 192), Labels: labels})
	b.edges = append(b.edges, model.GraphEdge{From: id, To: "node:" + b.out.NodeID, Rel: "runs_on"})
	b.fact(id, "service.spec", spec)
	b.fact(id, "service.state", state)
	b.fact(id, "service.listen", listen)
}

func (b *serviceBatch) fact(id, key string, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		b.err = err
		return
	}
	b.out.Facts = append(b.out.Facts, model.GraphFact{Entity: id, Key: key, Value: raw, TTLSec: b.out.TTLSec})
}

func (b *serviceBatch) batch() (model.FactBatch, error) {
	if b.err != nil {
		return model.FactBatch{}, b.err
	}
	b.out.Edges = b.edges
	return b.out, nil
}
