package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

const (
	defaultDockerSocket    = "/var/run/docker.sock"
	maxDockerResponseBytes = 2 << 20
	dockerRequestTimeout   = 3 * time.Second
)

// DockerContainerSummary is the strict allowlist of fields decoded from Docker
// Engine's `GET /containers/json`. This collector intentionally NEVER calls
// `/containers/{id}/json` (inspect), which exposes container `Env` secrets.
type DockerContainerSummary struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Status string            `json:"Status"`
	Labels map[string]string `json:"Labels"`
	Ports  []DockerPort      `json:"Ports"`
}

type DockerPort struct {
	IP          string `json:"IP,omitempty"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort,omitempty"`
	Type        string `json:"Type"`
}

// DockerFetcher reads the raw JSON response of `GET /containers/json`.
// Production uses a GET-only Unix-socket client; tests inject fixtures.
type DockerFetcher func(ctx context.Context) ([]byte, error)

// FetchDockerContainersUnix performs a strict read-only `GET /containers/json`
// over socketPath. Returns (nil, os.ErrNotExist) when the socket is absent.
func FetchDockerContainersUnix(ctx context.Context, socketPath string) ([]byte, error) {
	if socketPath == "" {
		socketPath = defaultDockerSocket
	}
	if _, err := os.Stat(socketPath); err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dctx, "unix", socketPath)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   dockerRequestTimeout,
		Transport: transport,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json?all=1", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker /containers/json status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxDockerResponseBytes))
}

// dockerContainerDir is where Docker keeps its containers by default.
const dockerContainerDir = "/var/lib/docker/containers"

// containers lists the host's containers. The daemon has to be running already:
// where Docker is started by its socket, connecting would start it. A host that
// has containers and no running daemon is an error, not a host without
// containers, so that the server shows them as unknown instead of dropping them.
func (r *Roster) containers(ctx context.Context, cache *CommandCache, view *hostView) ([]DockerContainerSummary, error) {
	v, err := cache.Once("containers", func() (any, error) {
		if !view.runs("dockerd") {
			dir := r.DockerDir
			if dir == "" {
				dir = dockerContainerDir
			}
			if left, _ := os.ReadDir(dir); r.hadDocker || len(left) > 0 {
				return nil, errors.New("list containers: Docker is not running")
			}
			return []DockerContainerSummary(nil), nil
		}
		r.hadDocker = true
		fetch := r.Docker
		if fetch == nil {
			fetch = func(ctx context.Context) ([]byte, error) { return FetchDockerContainersUnix(ctx, defaultDockerSocket) }
		}
		raw, err := fetch(ctx)
		if err != nil {
			return nil, fmt.Errorf("list containers: %w", err)
		}
		var list []DockerContainerSummary
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("decode containers: %w", err)
		}
		return list, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]DockerContainerSummary), nil
}

func (v *hostView) runs(exe string) bool {
	for _, p := range v.processes {
		if p.exe == exe {
			return true
		}
	}
	return false
}

// containerGroup is one service: a container of its own, or all replicas of a
// compose service.
type containerGroup struct {
	id, name         string
	project, service string
	members          []DockerContainerSummary
}

func groupContainers(nodeID string, list []DockerContainerSummary) []containerGroup {
	index := map[string]int{}
	var groups []containerGroup
	for _, c := range list {
		name := truncateString(c.ID, 12)
		if len(c.Names) > 0 && strings.Trim(c.Names[0], "/") != "" {
			name = strings.Trim(c.Names[0], "/")
		}
		g := containerGroup{id: serviceID(nodeID, "container", name), name: name}
		project, service := c.Labels["com.docker.compose.project"], c.Labels["com.docker.compose.service"]
		if project != "" && service != "" && c.Labels["com.docker.compose.oneoff"] != "True" {
			g.id, g.project, g.service = serviceID(nodeID, "compose", project, service), project, service
		}
		i, ok := index[g.id]
		if !ok {
			i = len(groups)
			index[g.id] = i
			groups = append(groups, g)
		}
		groups[i].members = append(groups[i].members, c)
	}
	for i := range groups {
		if len(groups[i].members) > 1 {
			groups[i].name = groups[i].service
		}
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].id < groups[j].id })
	return groups
}

// published lists the ports Docker forwards from the host.
func (g containerGroup) published() []socket {
	seen := map[socket]bool{}
	var out []socket
	for _, c := range g.members {
		for _, p := range c.Ports {
			s := socket{proto: p.Type, addr: p.IP, port: p.PublicPort}
			if p.PublicPort > 0 && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// containerActive puts Docker's states into systemd's words, so one rule
// judges both.
var containerActive = map[string]string{
	"running": "active", "paused": "active", "restarting": "activating",
	"created": "inactive", "exited": "inactive", "dead": "failed", "removing": "deactivating",
}

var containerExitRe = regexp.MustCompile(`^(?:Exited|Restarting) \((\d+)\)`)

// state is that of the replica that needs attention most. A replica that died
// while others run does not make the service stopped: it stays active, with the
// failure in result and the numbers in count and replicas.
func (g containerGroup) state() serviceState {
	urgency := map[string]int{"inactive": 1, "deactivating": 1, "active": 2, "activating": 3, "failed": 4}
	var worst serviceState
	running, died := 0, 0
	for _, c := range g.members {
		s := serviceState{Active: containerActive[c.State], Sub: truncateString(c.State, 32)}
		if s.Active == "active" {
			running++
		}
		if strings.HasSuffix(c.Status, "(unhealthy)") {
			s.Result = "unhealthy"
		}
		if m := containerExitRe.FindStringSubmatch(c.Status); m != nil {
			s.ExitCode, _ = strconv.Atoi(m[1])
			if s.Active == "inactive" && s.ExitCode != 0 {
				died = s.ExitCode
			}
		}
		if worst.Sub == "" || urgency[s.Active] > urgency[worst.Active] ||
			(urgency[s.Active] == urgency[worst.Active] && worst.Result == "" && s.Result != "") {
			worst = s
		}
	}
	if len(g.members) > 1 {
		worst.Count, worst.Replicas = running, len(g.members)
		if worst.Active == "active" && worst.Result == "" && died != 0 {
			worst.Result, worst.ExitCode = "exit-code", died
		}
	}
	return worst
}

var (
	exitedAgoRe = regexp.MustCompile(`^Exited \(\d+\) (?:(Less than a second)|About (a minute|an hour)|(\d{1,4}) (second|minute|hour|day|week|month|year)s?) ago$`)
	exitUnits   = map[string]time.Duration{
		"second": time.Second, "minute": time.Minute, "hour": time.Hour, "day": 24 * time.Hour,
		"week": 7 * 24 * time.Hour, "month": 30 * 24 * time.Hour, "year": 365 * 24 * time.Hour,
	}
)

// exitAge reads "Exited (0) 3 weeks ago": the age Docker shows and the unit
// it shows it in. The real age is at most one unit more.
func exitAge(status string) (age, unit time.Duration, ok bool) {
	m := exitedAgoRe.FindStringSubmatch(status)
	switch {
	case m == nil:
		return 0, 0, false
	case m[1] != "":
		return 0, time.Second, true
	case m[2] == "a minute":
		return time.Minute, time.Minute, true
	case m[2] == "an hour":
		return time.Hour, time.Hour, true
	}
	n, _ := strconv.Atoi(m[3])
	return time.Duration(n) * exitUnits[m[4]], exitUnits[m[4]], true
}

// exitedSince says, for each exited container, about when it went down.
// Docker's list has no exit time, only a text that says how long ago, in
// units that grow with the age, and inspect is not asked because it returns
// the environment. The time is right to one unit of that text or one scan
// interval, whichever is larger, and no better: a container that ran again
// and exited again between two scans may keep the time of its exit before.
// The one reader compares the time with seven days.
//
// A time derived from "3 weeks ago" moves forward with every scan for a week
// and then jumps back, which would change the batch each time. So the first
// one is kept for as long as the container stays down, and replaced only when
// the text can no longer mean the same exit. After a restart of the agent the
// time is derived again, and can then be earlier than before by up to one
// unit of the text.
func (r *Roster) exitedSince(list []DockerContainerSummary, at time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for _, c := range list {
		if c.State != "exited" {
			continue
		}
		latest, known := r.exited[c.ID]
		if age, unit, ok := exitAge(c.Status); ok {
			// The latest the exit can have been: the real age is the shown
			// one or more, except that Docker wrote the text up to a cycle's
			// ten seconds after at, and from an hour on rounds to the
			// nearest hour before it counts.
			bound := at.Add(-age + 10*time.Second)
			if unit >= time.Hour {
				bound = bound.Add(30 * time.Minute)
			}
			if earliest := at.Add(-age - unit); !known || earliest.After(latest) {
				latest = bound
			}
		} else if !known {
			continue // a text nobody here can read
		}
		out[c.ID] = latest
	}
	r.exited = out
	return out
}

// downSince is when the last replica went down, known when all are down.
func (g containerGroup) downSince(exited map[string]time.Time) string {
	var last time.Time
	for _, m := range g.members {
		down, ok := exited[m.ID]
		if !ok {
			return ""
		}
		if down.After(last) {
			last = down
		}
	}
	return last.UTC().Format(time.RFC3339)
}

// serviceLabelKeys are the org.latticenet.service.* labels that may leave the
// node. Any other label stays: people put credentials in labels.
var serviceLabelKeys = []string{"id", "group", "owner", "repo", "critical"}

// ContainersCollector reports every Docker container, running or not. It is
// separate from UnitsCollector because the server replaces a collector's rows
// as a whole: when Docker does not answer, its rows expire and units stay.
type ContainersCollector struct {
	Roster *Roster
}

func (c ContainersCollector) Name() string           { return "containers" }
func (c ContainersCollector) Cadence() time.Duration { return rosterCadence }
func (c ContainersCollector) TTL() time.Duration     { return rosterTTL }

func (c ContainersCollector) Collect(ctx context.Context, nodeID string, at time.Time, cache *CommandCache) (model.FactBatch, error) {
	view, err := c.Roster.view(ctx, at, cache)
	if err != nil {
		return model.FactBatch{}, err
	}
	list, err := c.Roster.containers(ctx, cache, view)
	if err != nil {
		return model.FactBatch{}, err
	}
	b := newServiceBatch(nodeID, c.Name(), at)
	exited := c.Roster.exitedSince(list, at)
	listed := map[string]bool{}
	groups := groupContainers(nodeID, list)
	for _, g := range groups {
		labels := map[string]string{
			"supervisor": "container", "image": g.members[0].Image,
			"compose_project": g.project, "compose_service": g.service,
		}
		if g.project != "" {
			labels["supervisor"] = "compose"
		}
		for _, key := range serviceLabelKeys {
			labels["lattice."+key] = truncateString(g.members[0].Labels["org.latticenet.service."+key], 128)
		}
		// A container on the host's network publishes nothing; its sockets are
		// in ss under its own cgroup.
		sockets := g.published()
		published, cut := portRanges(sockets, maxListenRanges)
		for _, m := range g.members {
			listed[m.ID] = true
			sockets = append(sockets, view.sockets[owner{kind: ownerContainer, name: m.ID}]...)
		}
		state := g.state()
		state.Since = g.downSince(exited)
		listen := newListenSet(sockets, nil)
		listen.Published = published
		listen.Truncated = listen.Truncated || cut
		b.add(g.id, g.name, labels, serviceSpec{Supervisor: labels["supervisor"]}, state, listen)
	}
	// Podman, containerd or a second Docker daemon: known by its processes only.
	for _, o := range view.owners(ownerContainer) {
		if listed[o.name] {
			continue
		}
		name := truncateString(o.name, 12)
		listen := view.listening(o)
		listen.Published = []string{}
		b.add(serviceID(nodeID, "container", name), name,
			map[string]string{"supervisor": "container", "exe": view.first[o].exe},
			serviceSpec{Supervisor: "container"}, serviceState{Active: "active", Sub: "running"}, listen)
	}
	b.addConnections(view, groups)
	return b.batch()
}
