package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LatticeNet/lattice-node-agent/internal/collect"
	"github.com/LatticeNet/lattice-sdk/model"
)

func TestFactsAreReportedOnLinuxUnlessTurnedOff(t *testing.T) {
	for _, c := range []struct {
		goos, value string
		want        bool
	}{{"linux", "", true}, {"linux", "0", false}, {"darwin", "", false}, {"darwin", "1", true}} {
		t.Setenv("LATTICE_REPORT_FACTS", c.value)
		if got := reportFactsDefault(c.goos); got != c.want {
			t.Errorf("%s with %q: got %v, want %v", c.goos, c.value, got, c.want)
		}
	}
}

func TestUsageCollectorVetoes(t *testing.T) {
	if buildUsageSampler(agentConfig{ReportFacts: false}) != nil ||
		buildUsageSampler(agentConfig{ReportFacts: true, Level: model.AgentLevelPrivate}) != nil ||
		buildUsageSampler(agentConfig{ReportFacts: true, DisableCollectors: "usage"}) != nil {
		t.Fatal("usage not vetoed")
	}
	s := buildUsageSampler(agentConfig{ReportFacts: true, Level: model.AgentLevelObserve, DisableCollectors: "kernelnet, services,docker"})
	if s == nil || !s.DisableKernelNet || !s.DisableUnits || !s.DisableContainers {
		t.Fatal("individual usage vetoes not honored")
	}
	sched := buildFactScheduler(t.Context(), "n", "units,containers,certs,sockmem", "", false)
	if len(sched.Tick(t.Context(), true)) != 0 {
		t.Fatal("kernelnet still collected as facts")
	}
}

func TestRunUsageLoopPostsOnlyAfterFiveMinutes(t *testing.T) {
	proc := t.TempDir()
	if err := os.Mkdir(filepath.Join(proc, "net"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "net/snmp"), []byte("Udp: InErrors\nUdp: 5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		cfg := agentConfig{NodeID: "old", Server: "https://old.invalid", ReportFacts: true, DisableCollectors: "units,containers"}
		sampler := buildUsageSampler(cfg)
		sampler.Roster.ProcRoot = proc
		oldClient := httpClient
		defer func() { httpClient = oldClient }()
		var posts []model.UsageReport
		httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var report model.UsageReport
			if r.Method != "POST" || r.URL.String() != "https://new.invalid/api/agent/usage" || json.NewDecoder(r.Body).Decode(&report) != nil {
				t.Error("wrong usage request")
			}
			posts = append(posts, report)
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var beat heartbeat
		beat.setConfig(cfg)
		go runUsageLoop(ctx, beat.config, sampler)
		synctest.Wait()
		time.Sleep(5*time.Minute - time.Second)
		if len(posts) != 0 {
			t.Fatal("posted a partial window")
		}
		cfg.NodeID, cfg.Server = "new", "https://new.invalid"
		beat.setConfig(cfg)
		time.Sleep(time.Second)
		synctest.Wait()
		if len(posts) != 1 || posts[0].NodeID != "new" || posts[0].WindowSec != 300 || posts[0].KernelNet == nil || posts[0].KernelNet.UDPInErrors != 0 {
			t.Fatalf("usage reports: %+v", posts)
		}
	})
}

type testUnitScan struct{ state string }

func (*testUnitScan) Name() string           { return "units" }
func (*testUnitScan) Cadence() time.Duration { return time.Minute }
func (*testUnitScan) TTL() time.Duration     { return 5 * time.Minute }
func (c *testUnitScan) Collect(context.Context, string, time.Time, *collect.CommandCache) (model.FactBatch, error) {
	return model.FactBatch{Entities: []model.GraphEntity{{ID: "service:n/systemd/a.service", Kind: "service", Name: c.state}}}, nil
}

func TestReportHostFactsReplaysBeforeLiveAndDropsBadRequest(t *testing.T) {
	const marker = "PLANTED-RESPONSE-SECRET"
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)
	requests := make(chan model.FactBatch, 10)
	statuses := make(chan int, 5)
	for _, status := range []int{429, 503, 200, 400, 200} {
		statuses <- status
	}
	close(statuses)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch model.FactBatch
		if r.Method != "POST" || r.URL.Path != "/api/agent/facts" || json.NewDecoder(r.Body).Decode(&batch) != nil {
			t.Error("unexpected request")
		}
		requests <- batch
		status := <-statuses
		if status != 200 {
			http.Error(w, marker, max(status, 400))
			return
		}
		_ = json.NewEncoder(w).Encode(model.FactBatchAck{OK: true, StoredHash: batch.Hash})
	}))
	defer srv.Close()
	cfg := agentConfig{NodeID: "n", Server: srv.URL, ReportFacts: true}
	start := time.Now().UTC().Add(time.Hour)
	now := start
	unit := &testUnitScan{state: "failed"}
	sched := collect.NewScheduler(collect.SchedulerOptions{NodeID: "n", Now: func() time.Time { return now }, Collectors: []collect.Collector{unit}})
	b, err := collect.NewFactBuffer(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= 15; i++ {
		now = start.Add(time.Duration(i) * time.Minute)
		if i == 15 {
			unit.state = "active"
		}
		reportHostFacts(t.Context(), cfg, sched, b, i == 0 || i == 1 || i == 15)
	}
	if len(requests) != 5 {
		t.Fatalf("received %d requests", len(requests))
	}
	failed, retry, full, confirmation, live := <-requests, <-requests, <-requests, <-requests, <-requests
	if failed.HashOnly || !failed.SentAt.IsZero() || retry.Hash != failed.Hash || retry.SentAt.IsZero() || full.Hash != failed.Hash || !full.ObservedAt.Equal(start) || full.SentAt.IsZero() {
		t.Fatalf("wrong replay sequence: %+v %+v %+v", failed, retry, full)
	}
	if !confirmation.HashOnly || confirmation.Hash != full.Hash || !confirmation.ObservedAt.Equal(start.Add(time.Minute)) || confirmation.SentAt.IsZero() || live.HashOnly || live.Hash == full.Hash || !live.SentAt.IsZero() {
		t.Fatalf("wrong confirmation or live batch: %+v %+v", confirmation, live)
	}
	if _, ok := b.Front(); ok || strings.Count(logs.String(), "HTTP 400") != 1 || strings.Contains(logs.String(), marker) {
		t.Fatalf("queue not drained or unsafe logs: %s", logs.String())
	}
}
