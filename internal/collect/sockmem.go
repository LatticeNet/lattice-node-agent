package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// SocketMemEntry is one listening socket parsed from `ss -tunlpmH`, combining
// listener identity with kernel receive/send buffer limits and drop counts.
type SocketMemEntry struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
	RB      uint64 `json:"rb"` // skmem receive buffer limit (bytes)
	TB      uint64 `json:"tb"` // skmem send buffer limit (bytes)
	Drops   uint64 `json:"drops"`

	// pids are all processes that hold a socket at this address. PID names
	// one of them, which is enough for a buffer and not for saying whose
	// answer comes from there.
	pids []int
}

var (
	ssUsersRe = regexp.MustCompile(`\("([^"]+)",pid=(\d+)`)
	ssSkmemRe = regexp.MustCompile(`skmem:\(([^)]+)\)`)
)

// ParseSSSocketMem parses `ss -tunlpmH` (or `ss -unlpmH`) output. Each socket
// line may be followed by an indented `skmem:(r...,rb...,t...,tb...,f...,w...,o...,bl...,d...)`
// continuation line. Continuation lines are attached to their socket BEFORE
// deduplicating SO_REUSEPORT workers so buffer minimums and drop sums operate
// on real skmem values. Entries are sorted deterministically by
// (proto, port, address, process).
func ParseSSSocketMem(raw []byte) ([]SocketMemEntry, error) {
	lines := strings.Split(string(raw), "\n")
	var parsed []SocketMemEntry

	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		// Continuation line with skmem:(...) attaches to the immediately preceding raw socket entry.
		if strings.HasPrefix(trimmed, "skmem:") {
			if len(parsed) > 0 {
				applySkmem(&parsed[len(parsed)-1], trimmed)
			}
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		addr, port, ok := splitSSLocalAddr(fields[4])
		if !ok || port <= 0 {
			continue
		}
		entry := SocketMemEntry{
			Proto:   proto,
			Address: addr,
			Port:    port,
		}
		for _, m := range ssUsersRe.FindAllStringSubmatch(trimmed, -1) {
			pid, _ := strconv.Atoi(m[2])
			entry.pids = append(entry.pids, pid)
			// systemd keeps the socket of a socket-activated service open too;
			// the service is the one to name.
			if entry.PID == 0 || entry.PID == 1 {
				entry.Process, entry.PID = m[1], pid
			}
		}
		if strings.Contains(trimmed, "skmem:") {
			applySkmem(&entry, trimmed)
		}
		parsed = append(parsed, entry)
	}

	entries := make([]SocketMemEntry, 0, len(parsed))
	seen := map[string]int{}
	for _, entry := range parsed {
		dedupKey := fmt.Sprintf("%s|%s|%d|%s", entry.Proto, entry.Address, entry.Port, entry.Process)
		if idx, exists := seen[dedupKey]; exists {
			// Multiple SO_REUSEPORT listeners on the same tuple: keep worst (lowest)
			// non-zero buffer and sum drops so misconfigured workers are never masked.
			if entry.RB > 0 && (entries[idx].RB == 0 || entry.RB < entries[idx].RB) {
				entries[idx].RB = entry.RB
			}
			if entry.TB > 0 && (entries[idx].TB == 0 || entry.TB < entries[idx].TB) {
				entries[idx].TB = entry.TB
			}
			entries[idx].Drops += entry.Drops
			entries[idx].pids = append(entries[idx].pids, entry.pids...)
			continue
		}
		seen[dedupKey] = len(entries)
		entries = append(entries, entry)
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Proto != entries[j].Proto {
			return entries[i].Proto < entries[j].Proto
		}
		if entries[i].Port != entries[j].Port {
			return entries[i].Port < entries[j].Port
		}
		if entries[i].Address != entries[j].Address {
			return entries[i].Address < entries[j].Address
		}
		return entries[i].Process < entries[j].Process
	})
	return entries, nil
}

func applySkmem(entry *SocketMemEntry, text string) {
	m := ssSkmemRe.FindStringSubmatch(text)
	if len(m) != 2 {
		return
	}
	for _, token := range strings.Split(m[1], ",") {
		tok := strings.TrimSpace(token)
		switch {
		case strings.HasPrefix(tok, "rb"):
			if v, err := strconv.ParseUint(tok[2:], 10, 64); err == nil {
				entry.RB = v
			}
		case strings.HasPrefix(tok, "tb"):
			if v, err := strconv.ParseUint(tok[2:], 10, 64); err == nil {
				entry.TB = v
			}
		case strings.HasPrefix(tok, "d"):
			if v, err := strconv.ParseUint(tok[1:], 10, 64); err == nil {
				entry.Drops = v
			}
		}
	}
}

func splitSSLocalAddr(raw string) (string, int, bool) {
	// Strip interface suffix such as 127.0.0.53%lo:53 or [fe80::1%eth0]:22.
	if strings.HasPrefix(raw, "[") {
		host, portStr, err := net.SplitHostPort(raw)
		if err != nil {
			return "", 0, false
		}
		if pct := strings.IndexByte(host, '%'); pct >= 0 {
			host = host[:pct]
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return "", 0, false
		}
		return host, port, true
	}
	idx := strings.LastIndexByte(raw, ':')
	if idx <= 0 || idx+1 >= len(raw) {
		return "", 0, false
	}
	host := raw[:idx]
	if pct := strings.IndexByte(host, '%'); pct >= 0 {
		host = host[:pct]
	}
	port, err := strconv.Atoi(raw[idx+1:])
	if err != nil {
		return "", 0, false
	}
	return host, port, true
}

// SockMemCollector reads listening sockets and kernel socket buffer sizes using
// the shared per-cycle CommandCache (`ss -tunlpmH`) so guardreality and sockmem
// do not spawn duplicate ss processes.
type SockMemCollector struct {
	SSBinary string
	Interval time.Duration
	FactTTL  time.Duration
}

func (c SockMemCollector) Name() string { return "sockmem" }

func (c SockMemCollector) Cadence() time.Duration {
	if c.Interval > 0 {
		return c.Interval
	}
	return 60 * time.Second
}

func (c SockMemCollector) TTL() time.Duration {
	if c.FactTTL > 0 {
		return c.FactTTL
	}
	return 180 * time.Second
}

func (c SockMemCollector) Collect(ctx context.Context, nodeID string, at time.Time, cache *CommandCache) (model.FactBatch, error) {
	bin := strings.TrimSpace(c.SSBinary)
	if bin == "" {
		bin = "ss"
	}
	out, err := cache.Run(ctx, bin, "-tunlpmH")
	if err != nil {
		return model.FactBatch{}, fmt.Errorf("run %s -tunlpmH: %w", bin, err)
	}
	entries, err := ParseSSSocketMem(out)
	if err != nil {
		return model.FactBatch{}, err
	}

	ttlSec := int(c.TTL().Seconds())
	nodeEntityID := "node:" + nodeID
	entities := make([]model.GraphEntity, 0, len(entries))
	edges := make([]model.GraphEdge, 0, len(entries))
	facts := make([]model.GraphFact, 0, len(entries))
	seenID := map[string]int{}

	for _, e := range entries {
		// Buffers and drops matter where packets cross a network. A proxy pool
		// with a thousand loopback ports used to push the batch over the
		// server's entity limit, which refused all of it.
		if a, err := netip.ParseAddr(e.Address); err == nil && a.IsLoopback() {
			continue
		}
		addrSeg := sanitizeListenerAddr(e.Address)
		id := fmt.Sprintf("listener:%s/%s/%s/%d", nodeID, e.Proto, addrSeg, e.Port)
		if e.Process != "" {
			id += "/" + sanitizeEntitySegment(e.Process)
		}
		id = truncateString(id, 192)
		if _, dup := seenID[id]; dup {
			continue
		}
		seenID[id] = len(entities)
		labels := map[string]string{
			"proto":   e.Proto,
			"address": truncateString(e.Address, 256),
			"port":    strconv.Itoa(e.Port),
		}
		if e.Process != "" {
			labels["process"] = truncateString(e.Process, 256)
		}
		name := fmt.Sprintf("%s %s:%d", e.Proto, e.Address, e.Port)
		if e.Process != "" {
			name = e.Process + " (" + name + ")"
		}
		name = truncateString(name, 192)
		entities = append(entities, model.GraphEntity{
			ID:     id,
			Kind:   "listener",
			Name:   name,
			Labels: labels,
		})
		edges = append(edges, model.GraphEdge{
			From: id,
			To:   nodeEntityID,
			Rel:  "runs_on",
		})
		val, err := json.Marshal(struct {
			RB    uint64 `json:"rb"`
			TB    uint64 `json:"tb"`
			Drops uint64 `json:"drops"`
		}{RB: e.RB, TB: e.TB, Drops: e.Drops})
		if err != nil {
			return model.FactBatch{}, err
		}
		facts = append(facts, model.GraphFact{
			Entity: id,
			Key:    "socket.skmem",
			Value:  val,
			TTLSec: ttlSec,
		})
	}

	return model.FactBatch{
		NodeID:     nodeID,
		Collector:  c.Name(),
		Schema:     model.GraphSchemaV1,
		ObservedAt: at.UTC(),
		TTLSec:     ttlSec,
		Entities:   entities,
		Edges:      edges,
		Facts:      facts,
	}, nil
}

// sanitizeListenerAddr normalizes a listening IP/wildcard from `ss` into a
// graph entity ID segment matching server identRe (`[a-zA-Z0-9._:/@-]`).
// Wildcard `*` becomes `any`; any unexpected character becomes `_`.
func sanitizeListenerAddr(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" || trimmed == "*" {
		return "any"
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == ':' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "any"
	}
	return b.String()
}
