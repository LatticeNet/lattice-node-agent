package collect

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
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
	// maxServices is below the server's 512 entities per batch, which refuses
	// a larger batch whole.
	maxServices = 500
	// maxListenBytes is what all service.listen facts of a batch may take of
	// the 2 MiB the server accepts. The largest batch seen is 0.1 MB.
	maxListenBytes = 1 << 20
	maxFactBytes   = 16 << 10

	unitProperties      = "Id,LoadState,ActiveState,SubState,Result,UnitFileState,NRestarts,FragmentPath,DropInPaths,MainPID,ActiveEnterTimestamp,Type"
	runtimeUnitDir      = "/run/systemd/system/"
	maxTrialStatusBytes = 4 << 10
)

var (
	trialIDPattern     = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	trialReasonPattern = regexp.MustCompile(`^[a-z0-9_]{0,40}$`)
	trialUnitPattern   = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,128}\.service$`)
)

// UnitsCollector reports every systemd service that runs, has failed, is
// enabled, or was installed by hand, every user service that runs, and the
// processes that belong to neither a unit nor a container.
type UnitsCollector struct {
	Roster         *Roster
	Fronts         FrontConfigs
	TrialStatusDir string // defaults to /run/lattice-trials/status

	units    []unitStatus
	seen     string
	queried  time.Time
	interval time.Duration // tests only
}

type unitStatus struct {
	name, origin, enabled, typ string // origin is empty when the unit file is gone
	active, sub, result, since string
	restarts, mainPID          int
	trial                      bool
}

// serviceSpec, serviceState and listenSet are common to every service.
type serviceSpec struct {
	Supervisor string `json:"supervisor"`
	Origin     string `json:"origin,omitempty"`
	Enabled    string `json:"enabled,omitempty"`
	Type       string `json:"type,omitempty"`
}

type serviceState struct {
	Active      string `json:"active"` // systemd's words, for containers too
	Sub         string `json:"sub"`
	Result      string `json:"result,omitempty"`
	Restarts    int    `json:"restarts,omitempty"`
	Since       string `json:"since,omitempty"`
	Count       int    `json:"count,omitempty"` // processes, or replicas that run
	Replicas    int    `json:"replicas,omitempty"`
	ExitCode    int    `json:"exit_code,omitempty"`
	Trial       bool   `json:"trial,omitempty"`
	TrialID     string `json:"trial_id,omitempty"`
	TrialState  string `json:"trial_state,omitempty"`
	TrialReason string `json:"trial_reason,omitempty"`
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

	exeOf := make(map[int]string, len(view.processes))
	for _, p := range view.processes {
		exeOf[p.pid] = p.exe
	}

	// The watchdog can revert a trial while systemctl's answer is cached, or
	// remove a transient /run unit file completely on revert.
	statusPath := cmp.Or(c.TrialStatusDir, "/run/lattice-trials/status")
	statusDir, err := os.OpenRoot(statusPath)
	if err == nil {
		defer statusDir.Close()
	}
	b := newServiceBatch(nodeID, c.Name(), at)
	seenUnits := make(map[string]bool, len(c.units))
	for _, u := range c.units {
		seenUnits[u.name] = true
		state := serviceState{Active: u.active, Sub: u.sub, Result: u.result, Restarts: roughly(u.restarts), Since: u.since, Trial: u.trial}
		if statusDir != nil {
			state.readTrialStatus(statusDir, u.name)
		}
		// A revert can leave a previously disabled package unit inactive.
		if !u.reported() && state.TrialID == "" {
			continue
		}
		o := owner{kind: ownerUnit, name: u.name}
		exe := exeOf[u.mainPID]
		if exe == "" {
			exe = view.first[o].exe
		}
		b.add(serviceID(nodeID, "systemd", u.name), u.name,
			map[string]string{"supervisor": "systemd", "unit": u.name, "origin": u.origin, "exe": exe},
			serviceSpec{Supervisor: "systemd", Origin: u.origin, Enabled: u.enabled, Type: u.typ},
			state, view.listening(o))
	}
	if statusDir != nil {
		entries, _ := os.ReadDir(statusPath)
		for _, e := range entries[:min(len(entries), 64)] {
			unit, ok := strings.CutSuffix(e.Name(), ".json")
			if !ok || seenUnits[unit] || !trialUnitPattern.MatchString(unit) {
				continue
			}
			state := serviceState{Active: "inactive", Sub: "dead"}
			state.readTrialStatus(statusDir, unit)
			if state.TrialID == "" {
				continue
			}
			b.add(serviceID(nodeID, "systemd", unit), unit,
				map[string]string{"supervisor": "systemd", "unit": unit},
				serviceSpec{Supervisor: "systemd"},
				state, listenSet{})
		}
	}
	// Only a socket unit whose service is not running leaves systemd itself
	// holding a port.
	if o := (owner{kind: ownerInit}); len(view.sockets[o]) > 0 {
		b.add(serviceID(nodeID, "systemd", "init.scope"), "init.scope",
			map[string]string{"supervisor": "systemd", "unit": "init.scope", "origin": "package", "exe": view.first[o].exe},
			serviceSpec{Supervisor: "systemd", Origin: "package"},
			serviceState{Active: "active", Sub: "running"},
			view.listening(o))
	}
	for _, o := range view.owners(ownerUserUnit) {
		b.add(serviceID(nodeID, "systemd-user", o.uid, o.name), o.name,
			map[string]string{"supervisor": "systemd-user", "unit": o.name, "uid": o.uid, "exe": view.first[o].exe},
			serviceSpec{Supervisor: "systemd-user"},
			serviceState{Active: "active", Sub: "running"},
			view.listening(o))
	}
	for _, o := range view.owners(ownerProcess) {
		count := view.lasting[o]
		if len(view.sockets[o]) > 0 {
			count = max(count, 1)
		}
		if count == 0 {
			continue // a command somebody typed
		}
		b.add(serviceID(nodeID, "process", o.uid, o.name), o.name,
			map[string]string{"supervisor": "process", "uid": o.uid, "exe": o.name},
			serviceSpec{Supervisor: "process"},
			serviceState{Active: "active", Sub: "session", Count: count},
			view.listening(o))
	}

	// Docker being unreadable costs the links into containers, not the units.
	containers, _ := c.Roster.containers(ctx, cache, view)
	groups := groupContainers(nodeID, containers)
	c.Fronts.collect(ctx, b, view, groups)
	b.addConnections(view, groups)
	return b.batch()
}

func (s *serviceState) readTrialStatus(dir *os.Root, unit string) {
	if !filepath.IsLocal(unit) || filepath.Base(unit) != unit {
		return
	}
	name := unit + ".json"
	info, err := dir.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxTrialStatusBytes {
		return
	}
	file, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() > maxTrialStatusBytes {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxTrialStatusBytes))
	if err != nil || int64(len(raw)) != opened.Size() {
		return
	}
	status := struct {
		TrialID string  `json:"trial_id"`
		State   string  `json:"state"`
		Reason  *string `json:"reason"`
	}{Reason: new(string)} // An omitted reason is empty, but null is not a string.
	if json.Unmarshal(raw, &status) != nil || status.Reason == nil {
		return
	}
	if !trialIDPattern.MatchString(status.TrialID) || !trialReasonPattern.MatchString(*status.Reason) {
		return
	}
	switch status.State {
	case "active", "reverted", "promoted":
		s.TrialID, s.TrialState, s.TrialReason = status.TrialID, status.State, *status.Reason
	}
}

// roughly keeps two digits: the count of a crash loop grows on every scan, and
// each change makes the server write all services of the node again.
func roughly(n int) int {
	unit := 1
	for n/unit >= 100 {
		unit *= 10
	}
	return n / unit * unit
}

// refresh asks systemd again when a unit appeared, vanished or got a new first
// process since the last answer, and at least every unitRefresh.
func (c *UnitsCollector) refresh(ctx context.Context, at time.Time, cache *CommandCache, view *hostView) error {
	var running strings.Builder
	for _, o := range view.owners(ownerUnit) {
		fmt.Fprintf(&running, "%s=%d ", o.name, view.first[o].pid)
	}
	seen := running.String()
	age := at.Sub(c.queried)
	if seen == c.seen && age >= 0 && age < unitRefresh { // a clock set back makes it negative
		return nil
	}

	list, err := cache.Run(ctx, "systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager")
	if errors.Is(err, exec.ErrNotFound) {
		c.units, c.seen, c.queried = nil, seen, at // OpenRC, runit: only processes and containers
		return nil
	}
	if err != nil {
		return fmt.Errorf("systemctl list-units: %w", err)
	}
	// systemd forgets a unit that is stopped and disabled; its file remains.
	files, err := cache.Run(ctx, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager")
	if err != nil {
		return fmt.Errorf("systemctl list-unit-files: %w", err)
	}
	names := unitNames(list, files)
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

// unitNames joins the units systemd has loaded with the unit files that can be
// started on their own.
func unitNames(loaded, files []byte) []string {
	names := map[string]bool{}
	for _, line := range strings.Split(string(loaded), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !strings.HasSuffix(f[0], ".service") {
			continue
		}
		// A unit that something else merely mentions. One that still runs after
		// its file was deleted is "not-found active" and counts.
		if f[2] == "inactive" && (f[1] == "not-found" || f[1] == "masked") {
			continue
		}
		names[f[0]] = true
	}
	for _, line := range strings.Split(string(files), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasSuffix(f[0], ".service") || strings.HasSuffix(f[0], "@.service") {
			continue
		}
		switch f[1] {
		case "enabled", "enabled-runtime", "disabled", "linked", "linked-runtime":
			names[f[0]] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

func parseUnits(shown []byte) []unitStatus {
	var units []unitStatus
	seen := map[string]bool{}
	for _, block := range strings.Split(strings.TrimSpace(string(shown)), "\n\n") {
		p := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				p[k] = v
			}
		}
		if p["Id"] == "" || seen[p["Id"]] { // two names of one unit
			continue
		}
		seen[p["Id"]] = true
		u := unitStatus{
			name: p["Id"], origin: unitOrigin(p["FragmentPath"]), enabled: p["UnitFileState"], typ: p["Type"],
			active: p["ActiveState"], sub: p["SubState"], result: p["Result"],
			trial: strings.HasPrefix(p["FragmentPath"], runtimeUnitDir) ||
				slices.Contains(strings.Fields(p["DropInPaths"]), runtimeUnitDir+p["Id"]+".d/90-lattice-trial.conf"),
		}
		if p["LoadState"] == "not-found" {
			u.origin = ""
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

// reported leaves out what says nothing about the host: packages that were
// installed and never enabled, and one-shot jobs of the system that are done.
func (u unitStatus) reported() bool {
	switch {
	case u.origin == "local":
		return true
	case u.active == "inactive", u.sub == "exited":
		return u.enabled == "enabled" && u.typ != "oneshot"
	}
	return true
}

// serviceBatch gathers the services of one collector.
type serviceBatch struct {
	out      model.FactBatch
	services []serviceRow
	links    []model.GraphEdge
}

type serviceRow struct {
	entity   model.GraphEntity
	spec     serviceSpec
	state    serviceState
	listen   listenSet
	forwards []forwardRule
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
	b.services = append(b.services, serviceRow{
		entity: model.GraphEntity{ID: id, Kind: "service", Name: truncateString(name, 192), Labels: labels},
		spec:   spec, state: state, listen: listen,
	})
}

func (b *serviceBatch) batch() (model.FactBatch, error) {
	if len(b.services) > maxServices {
		// What runs or failed goes first. The server shows a source that sends
		// maxServices as incomplete.
		sort.SliceStable(b.services, func(i, j int) bool {
			return b.services[i].state.Active != "inactive" && b.services[j].state.Active == "inactive"
		})
		b.services = b.services[:maxServices]
	}
	kept := make(map[string]bool, len(b.services))
	listenBytes := 0
	for _, s := range b.services {
		id := s.entity.ID
		kept[id] = true
		for _, p := range slices.Concat(s.listen.Ports, s.listen.HighUDP, s.listen.Published) {
			listenBytes += len(p) + 3
		}
		if listenBytes > maxListenBytes {
			s.listen = listenSet{Ports: []string{}, Truncated: true}
		}
		b.out.Entities = append(b.out.Entities, s.entity)
		b.out.Edges = append(b.out.Edges, model.GraphEdge{From: id, To: "node:" + b.out.NodeID, Rel: "runs_on"})
		type fact struct {
			key   string
			value any
		}
		facts := []fact{{"service.spec", s.spec}, {"service.state", s.state}, {"service.listen", s.listen}}
		if len(s.forwards) > 0 {
			facts = append(facts, fact{"service.forwards", struct {
				Rules []forwardRule `json:"rules"`
			}{s.forwards}})
		}
		for _, f := range facts {
			raw, err := json.Marshal(f.value)
			if f.key == "service.listen" && len(raw) > maxFactBytes {
				s.listen.Published, s.listen.Truncated = nil, true
				raw, err = json.Marshal(s.listen)
			}
			if err != nil {
				return model.FactBatch{}, fmt.Errorf("encode %s of %s: %w", f.key, id, err)
			}
			b.out.Facts = append(b.out.Facts, model.GraphFact{Entity: id, Key: f.key, Value: raw, TTLSec: b.out.TTLSec})
		}
	}
	for _, l := range b.links {
		if kept[l.From] {
			b.out.Edges = append(b.out.Edges, l)
		}
	}
	return b.out, nil
}

// Each collector reports the connections its own services opened. Resolve
// containers here, after Docker has identified the replicas of each service.
func (b *serviceBatch) addConnections(view *hostView, groups []containerGroup) {
	if len(view.connections) == 0 || len(b.links) >= maxLinks {
		return
	}
	containers := map[string]string{}
	published := map[int]string{}
	for _, g := range groups {
		for _, m := range g.members {
			containers[m.ID] = g.id
		}
		for _, s := range g.published() {
			if s.proto == "tcp" && s.reachableLocally() {
				published[s.port] = g.id
			}
		}
	}
	id := func(o owner, port int) string {
		switch o.kind {
		case ownerContainer:
			if o.name == "" {
				return published[port]
			}
			if group := containers[o.name]; group != "" {
				return group
			}
			return serviceID(b.out.NodeID, "container", truncateString(o.name, 12))
		case ownerUnit:
			return serviceID(b.out.NodeID, "systemd", o.name)
		case ownerUserUnit:
			return serviceID(b.out.NodeID, "systemd-user", o.uid, o.name)
		case ownerProcess:
			return serviceID(b.out.NodeID, "process", o.uid, o.name)
		}
		return ""
	}
	type link struct {
		from, to string
		port     int
	}
	seen := map[link]bool{}
	for _, c := range view.connections {
		if (c.client.kind == ownerContainer) != (b.out.Collector == "containers") {
			continue
		}
		from, to := id(c.client, 0), id(c.server, c.port)
		if from != "" && to != "" && from != to {
			seen[link{from, to, c.port}] = true
		}
	}
	links := slices.SortedFunc(maps.Keys(seen), func(a, b link) int {
		return cmp.Or(cmp.Compare(a.from, b.from), cmp.Compare(a.to, b.to), cmp.Compare(a.port, b.port))
	})
	for _, l := range links[:min(len(links), maxLinks-len(b.links))] {
		b.links = append(b.links, model.GraphEdge{From: l.from, To: l.to, Rel: "connects_to", Seq: len(b.links) + 1, Attrs: map[string]string{"target_port": strconv.Itoa(l.port)}})
	}
}
