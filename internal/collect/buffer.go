package collect

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-node-agent/internal/statefile"
	"github.com/LatticeNet/lattice-sdk/model"
)

const (
	maxBufferedFacts   = 32
	maxFactBufferBytes = 512 << 10
	maxFactAge         = 24 * time.Hour
)

// FactBuffer belongs to the scan loop. Flush writes at most once per tick,
// even when a reconnect drains many batches.
type FactBuffer struct {
	path  string
	boot  string
	clock func() time.Duration
	queue []queuedFact
	bytes int // encoded entries including one separator each
	dirty bool
}

type queuedFact struct {
	Batch    model.FactBatch `json:"batch"`
	Captured time.Duration   `json:"captured_ns"`
	Boot     string          `json:"boot,omitempty"`
	size     int
}

// Anchor Go's monotonic clock to boot time so a process restart on Linux
// preserves the hold even if the host clock changed during the outage.
func NewFactBuffer(stateDir string) (*FactBuffer, error) {
	start := time.Now()
	var offset time.Duration
	b := &FactBuffer{clock: func() time.Duration { return offset + time.Since(start) }}
	if stateDir == "" {
		return b, nil
	}
	b.path = filepath.Join(stateDir, "fact-buffer.json")
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	uptime, _ := os.ReadFile("/proc/uptime")
	if seconds, _, ok := strings.Cut(string(uptime), " "); ok {
		if d, err := time.ParseDuration(seconds + "s"); err == nil {
			offset, b.boot = d, strings.TrimSpace(string(boot))
		}
	}
	raw, err := statefile.ReadBounded(b.path, maxFactBufferBytes)
	if os.IsNotExist(err) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	var saved []queuedFact
	if json.Unmarshal(raw, &saved) != nil {
		return b, errors.New("invalid fact buffer")
	}
	for _, q := range saved {
		if b.boot == "" || q.Boot != b.boot || q.Captured > b.clock() {
			// A reboot or container uptime reset breaks the monotonic timeline.
			// Use wall age once, then measure the rest of the hold on the new clock.
			q.Captured = b.clock() - max(0, time.Since(q.Batch.ObservedAt))
			q.Boot = b.boot
		}
		if err := b.append(q); err != nil {
			return b, err
		}
	}
	b.expire()
	return b, nil
}

// Capture records the start of Tick, before collecting or attempting delivery.
func (b *FactBuffer) Capture() time.Duration { return b.clock() }

func bufferable(collector string) bool {
	return collector == "units" || collector == "containers" || collector == "certs"
}

// Add excludes TTL keepalives and periodic full resends. The scheduler marks
// the next cadence even when the preceding full change was delivered live.
func (b *FactBuffer) Add(step StepResult, captured time.Duration) error {
	if !step.Emit || !bufferable(step.Batch.Collector) || (!step.Changed && !step.Confirm) {
		return nil
	}
	batch := step.Batch
	if step.Confirm {
		batch.HashOnly = true
		batch.Entities, batch.Edges, batch.Facts = nil, nil, nil
	}
	return b.append(queuedFact{Batch: batch, Captured: captured, Boot: b.boot})
}

func (b *FactBuffer) append(q queuedFact) error {
	if !bufferable(q.Batch.Collector) {
		return nil
	}
	data, err := json.Marshal(q)
	if err != nil {
		return err
	}
	q.size = len(data) + 1
	if q.size+1 > maxFactBufferBytes {
		return errors.New("fact batch exceeds offline buffer capacity")
	}
	for len(b.queue) >= maxBufferedFacts || b.bytes+q.size+1 > maxFactBufferBytes {
		b.Remove()
	}
	b.queue = append(b.queue, q)
	b.bytes += q.size
	b.dirty = true
	return nil
}

func (b *FactBuffer) expire() {
	now := b.clock()
	for len(b.queue) > 0 && now-b.queue[0].Captured >= maxFactAge {
		b.Remove()
	}
}

// Front returns a replay copy, leaving the original capture intact on failure.
func (b *FactBuffer) Front() (model.FactBatch, bool) {
	b.expire()
	if len(b.queue) == 0 {
		return model.FactBatch{}, false
	}
	q := b.queue[0]
	q.Batch.SentAt = q.Batch.ObservedAt.Add(max(0, b.clock()-q.Captured))
	return q.Batch, true
}

func (b *FactBuffer) Remove() {
	b.bytes -= b.queue[0].size
	b.queue = slices.Delete(b.queue, 0, 1)
	b.dirty = true
}

// Rekey applies the current node vetoes to persisted entries too. A renamed
// node must own every graph reference, not just the outer envelope.
func (b *FactBuffer) Rekey(nodeID string, disabled []string) error {
	old := b.queue
	b.queue, b.bytes = nil, 0
	hashes := map[string]string{}
	var rekeyErr error
	for _, q := range old {
		batch := &q.Batch
		if slices.Contains(disabled, batch.Collector) {
			b.dirty = true
			continue
		}
		if batch.NodeID != nodeID {
			rewrite := func(id string) string {
				if id == "node:"+batch.NodeID {
					return "node:" + nodeID
				}
				kind, rest, ok := strings.Cut(id, ":")
				if ok && strings.HasPrefix(rest, batch.NodeID+"/") {
					return kind + ":" + nodeID + rest[len(batch.NodeID):]
				}
				return id
			}
			for i := range batch.Entities {
				batch.Entities[i].ID = rewrite(batch.Entities[i].ID)
			}
			for i := range batch.Edges {
				batch.Edges[i].From = rewrite(batch.Edges[i].From)
				batch.Edges[i].To = rewrite(batch.Edges[i].To)
			}
			for i := range batch.Facts {
				batch.Facts[i].Entity = rewrite(batch.Facts[i].Entity)
			}
			batch.NodeID = nodeID
			if !batch.HashOnly {
				hash, err := CanonicalHash(*batch)
				if err != nil {
					return err
				}
				hashes[batch.Hash] = hash
			}
			if hash, ok := hashes[batch.Hash]; ok {
				batch.Hash = hash
			}
		}
		if err := b.append(q); err != nil {
			// A longer canonical ID may push this batch past the byte cap.
			// Do not lose the newer captures behind it.
			b.dirty = true
			rekeyErr = err
		}
	}
	return rekeyErr
}

func (b *FactBuffer) Flush() error {
	b.expire()
	if !b.dirty || b.path == "" {
		return nil
	}
	raw, err := json.Marshal(b.queue)
	if err != nil {
		return err
	}
	if err := statefile.WriteAtomic(b.path, raw, 0o600); err != nil {
		return err
	}
	b.dirty = false
	return nil
}
