package collect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// maxEntityID is below the server's 192, because the server replaces the
	// node's old name in an id with a longer one after a rekey.
	maxEntityID = 160
	// maxListenRanges, for both lists of service.listen together, keeps the
	// fact below the server's 16 KiB limit; past it the fact says truncated.
	maxListenRanges = 160
	// highUDPHold is how long a UDP socket in the ephemeral range must stay
	// bound before it is reported. ss cannot tell a listener from the socket
	// behind an outbound QUIC connection, and those come and go every scan.
	highUDPHold = 15 * time.Minute
)

type ownerKind int

const (
	ownerProcess ownerKind = iota // no unit and no container: a login or desktop session
	ownerUnit
	ownerUserUnit
	ownerContainer
	ownerInit
)

// owner is what a process belongs to. On cgroup v2 every process is in exactly
// one cgroup, so every process has exactly one owner.
type owner struct {
	kind ownerKind
	name string // unit name, full container id, or executable name
	uid  string // user units and loose processes
}

type process struct {
	pid    int
	exe    string // base name only; the path stays on the node
	owner  owner
	v2Path string // host-local only; empty on the v1 hierarchy
}

// listenSet is what one owner has bound.
type listenSet struct {
	Ports     []string `json:"ports"`
	HighUDP   []string `json:"udp_high,omitempty"`
	Published []string `json:"published,omitzero"`
	Truncated bool     `json:"truncated,omitempty"`
}

// hostView is one look at the processes and sockets of the host.
type hostView struct {
	processes []process
	byPID     map[int]owner
	first     map[owner]process // the lowest pid, usually the parent
	lasting   map[owner]int     // processes that were there one scan ago
	sockets   map[owner][]socket
	highUDP   map[owner][]socket
	// disputed are the sockets that processes of more than one owner hold,
	// or a process nobody here knows. Only the certificates need it: what
	// answers at such an address cannot be credited to one service.
	disputed    map[socket]bool
	connections []localConnection
}

type socket struct {
	proto string
	addr  string
	port  int
}

// Roster reads /proc and ss once per cycle for the collectors that share it.
type Roster struct {
	ProcRoot  string // default /proc
	SSBinary  string // default ss
	Docker    DockerFetcher
	DockerDir string // default /var/lib/docker/containers

	connUntil map[localConnection]time.Time
	udpSince  map[string]time.Time
	lastPIDs  map[int]string       // executable by pid, one scan ago
	hadDocker bool                 // a daemon with its data elsewhere
	exited    map[string]time.Time // about when each container that is down went down
}

func (r *Roster) view(ctx context.Context, at time.Time, cache *CommandCache) (*hostView, error) {
	v, err := cache.Once("roster", func() (any, error) { return r.look(ctx, at, cache) })
	if err != nil {
		return nil, err
	}
	return v.(*hostView), nil
}

func (r *Roster) look(ctx context.Context, at time.Time, cache *CommandCache) (*hostView, error) {
	root := r.ProcRoot
	if root == "" {
		root = "/proc"
	}
	ss := r.SSBinary
	if ss == "" {
		ss = "ss"
	}
	// Sockets first: a process that starts between the two reads is then a
	// process without a socket, not a socket without an owner.
	out, err := cache.Run(ctx, ss, "-tunlpmH")
	if err != nil {
		return nil, fmt.Errorf("run %s -tunlpmH: %w", ss, err)
	}
	entries, err := ParseSSSocketMem(out)
	if err != nil {
		return nil, err
	}
	processes, err := readProcesses(root)
	if err != nil {
		return nil, err
	}

	v := &hostView{
		processes: processes,
		byPID:     make(map[int]owner, len(processes)),
		first:     map[owner]process{},
		lasting:   map[owner]int{},
		sockets:   map[owner][]socket{},
		highUDP:   map[owner][]socket{},
		disputed:  map[socket]bool{},
	}
	pids := make(map[int]string, len(processes))
	for _, p := range processes { // by pid
		v.byPID[p.pid] = p.owner
		pids[p.pid] = p.exe
		if _, ok := v.first[p.owner]; !ok {
			v.first[p.owner] = p
		}
		if r.lastPIDs == nil || r.lastPIDs[p.pid] == p.exe {
			v.lasting[p.owner]++
		}
	}
	r.lastPIDs = pids
	low, high := ephemeralRange(root)
	held := map[string]time.Time{}
	holders := map[socket]owner{}
	for _, e := range entries {
		s := socket{proto: e.Proto, addr: e.Address, port: e.Port}
		for _, pid := range e.pids {
			holder, known := v.byPID[pid]
			if known && holder.kind == ownerInit {
				continue // it keeps the socket of a service it started
			}
			if first, seen := holders[s]; !known || (seen && first != holder) {
				v.disputed[s] = true
			} else if !seen {
				holders[s] = holder
			}
		}
		o, ok := v.byPID[e.PID]
		// Published container ports belong to the container, and the Docker API
		// reports them there.
		if e.Process == "docker-proxy" {
			holders[s] = owner{kind: ownerContainer} // resolved by published port
			continue
		}
		if !ok {
			continue
		}
		if e.Proto != "udp" || e.Port < low || e.Port > high {
			v.sockets[o] = append(v.sockets[o], s)
			continue
		}
		key := fmt.Sprintf("%d/%s/%s:%d", o.kind, o.name, s.addr, s.port)
		since, seen := r.udpSince[key]
		if !seen {
			since = at
		}
		held[key] = since
		if at.Sub(since) >= highUDPHold {
			v.highUDP[o] = append(v.highUDP[o], s)
		}
	}
	r.udpSince = held
	// Filter before the runner's 1 MiB limit. Older ss versions may not
	// understand the filter; the parser still checks both addresses.
	established, err := cache.Run(ctx, ss, "-tnpH", "state", "established", "dst", "127.0.0.0/8", "or", "dst", "[::1]")
	if err != nil {
		established, err = cache.Run(ctx, ss, "-tnpH", "state", "established")
	}
	if err == nil {
		v.readConnections(established, holders)
	}
	// Keep recent observations through brief gaps without extending their
	// expiry on a missed scan. Current observations take priority at the cap.
	until := make(map[localConnection]time.Time, len(v.connections))
	for _, c := range v.connections {
		until[c] = at.Add(rosterTTL)
	}
	for c, end := range r.connUntil {
		if len(until) == maxLinks {
			break
		}
		if _, current := until[c]; !current && at.Before(end) && end.Sub(at) <= rosterTTL {
			until[c] = end
			v.connections = append(v.connections, c)
		}
	}
	r.connUntil = until
	return v, nil
}

type localConnection struct {
	client, server owner
	port           int
}

// With both protocol and state selected, ss normally starts at Recv-Q.
// Keep no peer information for a connection that leaves the host.
func (v *hostView) readConnections(raw []byte, holders map[socket]owner) {
	seen := map[localConnection]bool{}
	for line := range bytes.Lines(raw) {
		var local, peer netip.AddrPort
		for field := range bytes.FieldsSeq(line) {
			if bytes.IndexByte(field, ':') < 0 {
				continue
			}
			addr, err := netip.ParseAddrPort(string(field))
			if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
				break
			}
			if local.IsValid() {
				peer = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
				break
			}
			local = addr
		}
		if !peer.IsValid() {
			continue
		}
		// The accepted half points back to an ephemeral port, not a listener.
		wildcard := "0.0.0.0"
		if peer.Addr().Is6() {
			wildcard = "::"
		}
		var server owner
		var listening bool
		for _, addr := range []string{peer.Addr().String(), wildcard, "*"} {
			s := socket{"tcp", addr, int(peer.Port())}
			if v.disputed[s] {
				break
			}
			if server, listening = holders[s]; listening {
				break
			}
		}
		if !listening {
			continue
		}
		m := ssUsersRe.FindSubmatch(line)
		if m == nil {
			continue
		}
		pid, _ := strconv.Atoi(string(m[2]))
		client, known := v.byPID[pid]
		c := localConnection{client, server, int(peer.Port())}
		if known && client != server && !seen[c] {
			seen[c] = true
			v.connections = append(v.connections, c)
			if len(v.connections) == maxLinks {
				return
			}
		}
	}
}

// owners lists the owners of one kind in a fixed order.
func (v *hostView) owners(kind ownerKind) []owner {
	var out []owner
	for o := range v.first {
		if o.kind == kind {
			out = append(out, o)
		}
	}
	slices.SortFunc(out, func(a, b owner) int {
		return cmp.Or(cmp.Compare(a.uid, b.uid), cmp.Compare(a.name, b.name))
	})
	return out
}

func (v *hostView) listening(o owner) listenSet {
	return newListenSet(v.sockets[o], v.highUDP[o])
}

func newListenSet(sockets, highUDP []socket) listenSet {
	ports, cut := portRanges(sockets, maxListenRanges)
	high, cutHigh := portRanges(highUDP, maxListenRanges-len(ports))
	return listenSet{Ports: ports, HighUDP: high, Truncated: cut || cutHigh}
}

// portRanges renders sockets as "tcp/127.0.0.1:7001" and folds neighbouring
// ports into "tcp/127.0.0.1:20000-20999": some proxies hold a thousand ports.
func portRanges(sockets []socket, limit int) ([]string, bool) {
	sockets = slices.Clone(sockets)
	sort.Slice(sockets, func(i, j int) bool {
		a, b := sockets[i], sockets[j]
		if a.proto != b.proto {
			return a.proto < b.proto
		}
		if a.addr != b.addr {
			return a.addr < b.addr
		}
		return a.port < b.port
	})
	out := []string{}
	for i := 0; i < len(sockets); {
		first, last := sockets[i], sockets[i].port
		for i++; i < len(sockets); i++ {
			n := sockets[i]
			if n.proto != first.proto || n.addr != first.addr || n.port > last+1 {
				break
			}
			last = n.port
		}
		if len(out) == limit {
			return out, true
		}
		addr := first.addr
		if strings.Contains(addr, ":") {
			addr = "[" + addr + "]"
		}
		entry := fmt.Sprintf("%s/%s:%d", first.proto, addr, first.port)
		if last > first.port {
			entry += "-" + strconv.Itoa(last)
		}
		out = append(out, entry)
	}
	return out, false
}

// reachableLocally reports whether a client on the same host can reach the
// socket through 127.0.0.1 or ::1.
func (s socket) reachableLocally() bool {
	if s.addr == "*" {
		return true
	}
	a, err := netip.ParseAddr(s.addr)
	return err == nil && (a.IsLoopback() || a.IsUnspecified())
}

func ephemeralRange(root string) (int, int) {
	raw, err := os.ReadFile(filepath.Join(root, "sys/net/ipv4/ip_local_port_range")) // #nosec G304 -- a fixed file under /proc
	if f := strings.Fields(string(raw)); err == nil && len(f) == 2 {
		low, errLow := strconv.Atoi(f[0])
		high, errHigh := strconv.Atoi(f[1])
		if errLow == nil && errHigh == nil {
			return low, high
		}
	}
	return 32768, 60999 // the kernel's default
}

// readProcesses lists user processes with their owners. It reads the exe link,
// cgroup, and for loose processes the uid. It never reads cmdline or environ.
func readProcesses(root string) ([]process, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", root, err)
	}
	var out []process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(root, e.Name())
		exe, err := os.Readlink(filepath.Join(dir, "exe"))
		if errors.Is(err, fs.ErrNotExist) {
			continue // a kernel thread, or it has exited
		}
		if err == nil {
			exe = filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
		} else {
			// Not root: another user's exe link is unreadable, its name is not.
			comm, commErr := os.ReadFile(filepath.Join(dir, "comm")) // #nosec G304 -- a fixed file of a numeric pid under /proc
			if commErr != nil {
				continue
			}
			exe = strings.TrimSpace(string(comm))
		}
		cgroup, err := os.ReadFile(filepath.Join(dir, "cgroup")) // #nosec G304 -- a fixed file of a numeric pid under /proc
		if err != nil {
			continue
		}
		// Any bytes can be a file name, and the server takes only UTF-8.
		exe = strings.ToValidUTF8(exe, "_")
		path, v2 := cgroupPath(string(cgroup))
		o := ownerOfCgroup(path)
		if !v2 {
			path = ""
		}
		if o.kind == ownerProcess {
			o.name, o.uid = exe, readUID(dir)
		}
		out = append(out, process{pid: pid, exe: exe, owner: o, v2Path: path})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].pid < out[j].pid })
	return out, nil
}

// cgroupPath picks the v2 line of /proc/<pid>/cgroup, or systemd's own v1
// hierarchy on a host that still mounts one.
func cgroupPath(raw string) (path string, v2 bool) {
	v1 := ""
	for _, line := range strings.Split(raw, "\n") {
		if path, ok := strings.CutPrefix(line, "0::"); ok && path != "/" {
			return path, true
		}
		if _, path, ok := strings.Cut(line, ":name=systemd:"); ok {
			v1 = path
		}
	}
	return v1, false
}

var containerCgroupRe = regexp.MustCompile(`(?:docker[-/]|libpod-|cri-containerd-|crio-)([0-9a-f]{64})`)

func ownerOfCgroup(path string) owner {
	if m := containerCgroupRe.FindStringSubmatch(path); m != nil {
		return owner{kind: ownerContainer, name: m[1]}
	}
	if path == "/init.scope" {
		return owner{kind: ownerInit}
	}
	segments := strings.Split(path, "/")
	for i, s := range segments {
		if !strings.HasSuffix(s, ".service") {
			continue
		}
		uid, isManager := strings.CutPrefix(strings.TrimSuffix(s, ".service"), "user@")
		if !isManager {
			return owner{kind: ownerUnit, name: s}
		}
		rest := segments[i+1:]
		for _, u := range rest {
			if strings.HasSuffix(u, ".service") {
				return owner{kind: ownerUserUnit, name: u, uid: uid}
			}
		}
		if len(rest) == 0 || rest[0] == "init.scope" {
			return owner{kind: ownerUnit, name: s}
		}
		break // a desktop application or terminal in a scope of the user manager
	}
	return owner{kind: ownerProcess}
}

func readUID(dir string) string {
	raw, err := os.ReadFile(filepath.Join(dir, "status")) // #nosec G304 -- a fixed file of a numeric pid under /proc
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				return f[0]
			}
		}
	}
	return "unknown"
}

// serviceID builds "service:<node>/<supervisor>/<part>...".
func serviceID(nodeID, supervisor string, parts ...string) string {
	return entityID("service:"+nodeID+"/"+supervisor, parts...)
}

// entityID appends the parts to head. A part keeps every character the
// server's id grammar allows. When something had to be replaced or cut, the id
// ends in a hash of the real parts, so two names that look the same after
// replacement stay two entities.
func entityID(head string, parts ...string) string {
	changed := false
	id := head
	for _, part := range parts {
		if part == "" {
			changed = true
		}
		id += "/" + strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._:@-", r) {
				return r
			}
			changed = true
			return '_'
		}, part)
	}
	if !changed && len(id) <= maxEntityID {
		return id
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	suffix := "-" + hex.EncodeToString(sum[:5])
	return truncateString(id, maxEntityID-len(suffix)) + suffix
}
