package collect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func TestFactBufferCaptureAndConfirmation(t *testing.T) {
	h := newHost(t, fakeProcess{1, "app", "/system.slice/app.service", 0})
	h.list = "app.service loaded active running\n"
	h.show = shown("app.service", "active", "running", "/etc/systemd/system/app.service", "Environment="+secretMarker, "Description="+secretMarker)
	dir := t.TempDir()
	b, err := NewFactBuffer(dir)
	if err != nil {
		t.Fatal(err)
	}
	var mono time.Duration
	b.clock = func() time.Duration { return mono }
	observed := scanTime.Add(time.Hour)
	now := observed
	sched := NewScheduler(SchedulerOptions{NodeID: "old", Runner: h.run, Collectors: []Collector{h.units}, Now: func() time.Time { return now }, FullResend: 2 * time.Minute})
	for i := 0; i < 6; i++ {
		mono = time.Duration(i) * time.Minute
		now = observed.Add(mono)
		steps := sched.Tick(t.Context(), true)
		if len(steps) != 1 || steps[0].Err != nil {
			t.Fatalf("scan %d: %+v", i, steps)
		}
		if err := b.Add(steps[0], b.Capture()); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "fact-buffer.json")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file %v: %v", info, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), secretMarker) || !json.Valid(raw) {
		t.Fatalf("unsafe or invalid fact buffer: %v", err)
	}
	if err := b.Rekey("new", nil); err != nil {
		t.Fatal(err)
	}
	mono = 15 * time.Minute
	now = observed.Add(-time.Hour + mono) // NTP corrected the one-hour skew.
	full, ok := b.Front()
	if !ok || full.HashOnly || full.NodeID != "new" || !full.ObservedAt.Equal(observed) || !full.SentAt.Equal(observed.Add(mono)) || full.SentAt.Equal(now) {
		t.Fatalf("first replay: %+v", full)
	}
	hash, err := CanonicalHash(full)
	if err != nil || full.Hash != hash || len(full.Entities) != 1 || full.Entities[0].ID != "service:new/systemd/app.service" || full.Edges[0].To != "node:new" || full.Facts[0].Entity != full.Entities[0].ID {
		t.Fatalf("rekey: %+v", full)
	}
	b.Remove()
	confirm, ok := b.Front()
	if !ok || !confirm.HashOnly || confirm.Hash != full.Hash || !confirm.ObservedAt.Equal(observed.Add(time.Minute)) || confirm.SentAt != full.SentAt || len(confirm.Facts) != 0 {
		t.Fatalf("confirmation: %+v", confirm)
	}
	b.Remove()
	if _, ok := b.Front(); ok {
		t.Fatal("buffered a silent tick or periodic resend")
	}
}

func bufferedStep(collector string, i int) StepResult {
	return StepResult{Collector: collector, Emit: true, Changed: true, Batch: model.FactBatch{Collector: collector, NodeID: "n", ObservedAt: time.Now().UTC(), Hash: fmt.Sprint(i)}}
}

func TestFactBufferLimitsAndRestart(t *testing.T) {
	dir := t.TempDir()
	b, err := NewFactBuffer(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 34; i++ {
		if err := b.Add(bufferedStep("units", i), b.Capture()); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"sockmem", "kernelnet", "unexpected"} {
		if err := b.Add(bufferedStep(name, 0), b.Capture()); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	b, err = NewFactBuffer(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 2; i < 34; i++ {
		batch, ok := b.Front()
		if !ok || batch.Hash != fmt.Sprint(i) {
			t.Fatalf("FIFO position %d: %+v", i, batch)
		}
		b.Remove()
	}
	if _, ok := b.Front(); ok {
		t.Fatal("unexpected extra entry")
	}
	for i := 0; i < 3; i++ {
		step := bufferedStep("containers", i)
		step.Batch.Entities = []model.GraphEntity{{Name: strings.Repeat("x", 200<<10)}}
		if err := b.Add(step, b.Capture()); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "fact-buffer.json"))
	if err != nil || info.Size() > 512<<10 {
		t.Fatalf("serialized cap: %v %v", info, err)
	}
	if batch, ok := b.Front(); !ok || batch.Hash != "1" {
		t.Fatalf("byte limit: oldest retained hash %s", batch.Hash)
	}
	if err := b.Rekey("n", []string{"containers"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Front(); ok {
		t.Fatal("replayed disabled collector")
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	b, err = NewFactBuffer(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Front(); ok {
		t.Fatal("drained entries returned on restart")
	}
}

func TestFactBufferAgeAndMemoryOnly(t *testing.T) {
	b, err := NewFactBuffer("")
	if err != nil {
		t.Fatal(err)
	}
	var mono time.Duration
	b.clock = func() time.Duration { return mono }
	for i := range 2 {
		mono = time.Duration(i) * time.Hour
		if err := b.Add(bufferedStep("certs", i), b.Capture()); err != nil {
			t.Fatal(err)
		}
	}
	mono = 24 * time.Hour
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	batch, ok := b.Front()
	if !ok || batch.Hash != "1" || batch.SentAt.Sub(batch.ObservedAt) != 23*time.Hour || b.path != "" {
		t.Fatalf("age eviction: %+v", batch)
	}
	mono += time.Hour
	if _, ok := b.Front(); ok {
		t.Fatal("expired batch replayed")
	}
}
