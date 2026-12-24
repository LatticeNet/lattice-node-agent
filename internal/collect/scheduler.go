// Package collect provides cadence-aware, low-intrusion host collectors and
// shared per-cycle command caching for lattice-node-agent (Design 34).
//
// Security boundaries enforced across every collector here:
//   - Never reads /proc/*/environ or command-line arguments (tokens live there).
//   - Never invokes a shell; every external command uses fixed argument vectors.
//   - Every collector emits only allowlisted fact keys into model.FactBatch.
package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// Runner executes a fixed command without a shell.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// CommandCache deduplicates identical read-only command invocations within one
// collection cycle (for example, running `ss -tunlpmH` once for guardreality,
// singboxlive, and sockmem instead of multiple times per tick).
type CommandCache struct {
	mu      sync.Mutex
	runner  Runner
	entries map[string]cachedCommand
	once    map[string]onceResult
}

type onceResult struct {
	value any
	err   error
}

type cachedCommand struct {
	out []byte
	err error
}

// NewCommandCache wraps runner with per-cycle memoization.
func NewCommandCache(runner Runner) *CommandCache {
	return &CommandCache{
		runner:  runner,
		entries: map[string]cachedCommand{},
	}
}

// Run returns the cached result for (name, args) when already captured in this
// cycle, otherwise executes runner once and caches its output and error.
func (c *CommandCache) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if c == nil || c.runner == nil {
		return nil, fmt.Errorf("collect: command runner not configured")
	}
	key := name + "\x00" + strings.Join(args, "\x00")
	c.mu.Lock()
	if hit, ok := c.entries[key]; ok {
		c.mu.Unlock()
		return append([]byte(nil), hit.out...), hit.err
	}
	c.mu.Unlock()

	out, err := c.runner(ctx, name, args...)

	c.mu.Lock()
	c.entries[key] = cachedCommand{out: append([]byte(nil), out...), err: err}
	c.mu.Unlock()
	return append([]byte(nil), out...), err
}

// Once runs fn the first time key is asked for in this cycle and returns that
// result, error included, to every later caller. Collectors run one after the
// other, so fn may itself use the cache.
func (c *CommandCache) Once(key string, fn func() (any, error)) (any, error) {
	c.mu.Lock()
	r, ok := c.once[key]
	c.mu.Unlock()
	if ok {
		return r.value, r.err
	}
	r.value, r.err = fn()
	c.mu.Lock()
	if c.once == nil {
		c.once = map[string]onceResult{}
	}
	c.once[key] = r
	c.mu.Unlock()
	return r.value, r.err
}

// Reset clears cached outputs at the start of a new cycle.
func (c *CommandCache) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.entries)
	clear(c.once)
	c.mu.Unlock()
}

// Collector produces one model.FactBatch for a node.
type Collector interface {
	Name() string
	Cadence() time.Duration
	TTL() time.Duration
	Collect(ctx context.Context, nodeID string, at time.Time, cache *CommandCache) (model.FactBatch, error)
}

// CanonicalHash computes a deterministic SHA-256 over a batch's Entities,
// Edges, and Facts, ignoring timestamps so unchanged state yields the exact
// same digest across ticks.
func CanonicalHash(batch model.FactBatch) (string, error) {
	entities := make([]model.GraphEntity, len(batch.Entities))
	copy(entities, batch.Entities)
	sort.Slice(entities, func(i, j int) bool { return entities[i].ID < entities[j].ID })

	edges := make([]model.GraphEdge, len(batch.Edges))
	copy(edges, batch.Edges)
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		if edges[i].Rel != edges[j].Rel {
			return edges[i].Rel < edges[j].Rel
		}
		if edges[i].To != edges[j].To {
			return edges[i].To < edges[j].To
		}
		return edges[i].Seq < edges[j].Seq
	})

	facts := make([]model.GraphFact, len(batch.Facts))
	copy(facts, batch.Facts)
	sort.Slice(facts, func(i, j int) bool {
		if facts[i].Entity != facts[j].Entity {
			return facts[i].Entity < facts[j].Entity
		}
		return facts[i].Key < facts[j].Key
	})

	payload := struct {
		Collector string              `json:"collector"`
		Schema    string              `json:"schema"`
		Entities  []model.GraphEntity `json:"entities"`
		Edges     []model.GraphEdge   `json:"edges"`
		Facts     []model.GraphFact   `json:"facts"`
	}{
		Collector: batch.Collector,
		Schema:    batch.Schema,
		Entities:  entities,
		Edges:     edges,
		Facts:     facts,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("canonical hash marshal: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Scheduler drives independent collectors at their own cadences and suppresses
// duplicate full-body uploads when the canonical hash has not changed.
type Scheduler struct {
	nodeID        string
	fullResend    time.Duration
	now           func() time.Time
	collectors    []Collector
	states        map[string]*collectorState
	disabled      map[string]bool
	defaultRunner Runner
}

type collectorState struct {
	lastRun      time.Time
	lastHash     string
	lastFullSent time.Time
	confirmNext  bool
}

// SchedulerOptions configures a Scheduler.
type SchedulerOptions struct {
	NodeID     string
	FullResend time.Duration
	Now        func() time.Time
	Runner     Runner
	Disabled   []string
	Collectors []Collector
}

// NewScheduler creates a cadence-aware collector scheduler.
func NewScheduler(opts SchedulerOptions) *Scheduler {
	resend := opts.FullResend
	if resend <= 0 {
		resend = 30 * time.Minute
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	disabled := make(map[string]bool, len(opts.Disabled))
	for _, name := range opts.Disabled {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			disabled[trimmed] = true
		}
	}
	states := make(map[string]*collectorState, len(opts.Collectors))
	for _, col := range opts.Collectors {
		states[col.Name()] = &collectorState{}
	}
	return &Scheduler{
		nodeID:        strings.TrimSpace(opts.NodeID),
		fullResend:    resend,
		now:           nowFn,
		collectors:    append([]Collector(nil), opts.Collectors...),
		states:        states,
		disabled:      disabled,
		defaultRunner: opts.Runner,
	}
}

// StepResult is one collector execution outcome from Tick.
type StepResult struct {
	Collector string
	Batch     model.FactBatch
	Emit      bool // true when the batch should be transmitted (full or hash-only)
	Err       error
	Changed   bool `json:"-"` // a new snapshot, not a periodic full resend
	Confirm   bool `json:"-"` // first unchanged scan after a change
}

// Tick runs every enabled collector whose cadence is due using a single shared
// CommandCache. Unchanged snapshots emit nothing until FullResend elapses,
// unless emitHashKeepalive is true (for TTL refresh).
func (s *Scheduler) Tick(ctx context.Context, emitHashKeepalive bool) []StepResult {
	now := s.now()
	at := now.UTC()
	cache := NewCommandCache(s.defaultRunner)
	var out []StepResult

	for _, col := range s.collectors {
		name := col.Name()
		if s.disabled[name] {
			continue
		}
		st := s.states[name]
		if st == nil {
			st = &collectorState{}
			s.states[name] = st
		}
		cadence := col.Cadence()
		if !st.lastRun.IsZero() && cadence > 0 && now.Sub(st.lastRun) < cadence {
			continue
		}
		st.lastRun = now
		confirm := st.confirmNext
		st.confirmNext = false

		batch, err := col.Collect(ctx, s.nodeID, at, cache)
		if err != nil {
			out = append(out, StepResult{Collector: name, Err: err})
			continue
		}
		batch.NodeID = s.nodeID
		batch.Collector = name
		if batch.Schema == "" {
			batch.Schema = model.GraphSchemaV1
		}
		batch.ObservedAt = at
		if batch.TTLSec <= 0 && col.TTL() > 0 {
			batch.TTLSec = int(col.TTL().Seconds())
		}
		hash, err := CanonicalHash(batch)
		if err != nil {
			out = append(out, StepResult{Collector: name, Err: err})
			continue
		}
		batch.Hash = hash

		changed := st.lastHash == "" || st.lastHash != hash
		st.confirmNext = changed
		resendDue := st.lastFullSent.IsZero() || now.Sub(st.lastFullSent) >= s.fullResend
		if changed || resendDue {
			st.lastHash = hash
			st.lastFullSent = now
			out = append(out, StepResult{Collector: name, Batch: batch, Emit: true, Changed: changed, Confirm: confirm && !changed})
			continue
		}
		if emitHashKeepalive {
			keepalive := model.FactBatch{
				NodeID:     batch.NodeID,
				Collector:  batch.Collector,
				Schema:     batch.Schema,
				Hash:       hash,
				HashOnly:   true,
				ObservedAt: at,
				TTLSec:     batch.TTLSec,
			}
			out = append(out, StepResult{Collector: name, Batch: keepalive, Emit: true, Confirm: confirm})
			continue
		}
		out = append(out, StepResult{Collector: name, Batch: batch, Emit: false})
	}
	return out
}

// SyncStoredHash informs the scheduler of the server's stored hash (from
// FactBatchAck) so that if the server lost state or mismatched, the next due
// tick forces a full upload.
func (s *Scheduler) SyncStoredHash(collector, storedHash string) {
	st := s.states[collector]
	if st == nil {
		return
	}
	if storedHash != st.lastHash {
		// Resend without treating lost server state as a fresh local change.
		st.lastFullSent = time.Time{}
	}
}

// MarkUnsent resets a collector's run and hash state after a failed upload so
// the very next tick retries a full send rather than waiting a full cadence
// (critical for slow-cadence collectors like 6h cert checks).
func (s *Scheduler) MarkUnsent(collector string) {
	st := s.states[collector]
	if st == nil {
		return
	}
	st.lastRun = time.Time{}
	st.lastHash = ""
	st.lastFullSent = time.Time{}
}
