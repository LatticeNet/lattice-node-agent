package main

import (
	"context"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-node-agent/internal/collect"
	"github.com/LatticeNet/lattice-node-agent/internal/guardreality"
	"github.com/LatticeNet/lattice-sdk/model"
)

const factReportTimeout = 10 * time.Second

// reportFactsDefault turns facts on where the collectors work. A node that
// does not report them is missing from the list of services.
func reportFactsDefault(goos string) bool {
	fallback := "0"
	if goos == "linux" {
		fallback = "1"
	}
	return env("LATTICE_REPORT_FACTS", fallback) == "1"
}

func disabledCollectors(disableCollectors string) []string {
	var disabled []string
	for _, part := range strings.Split(disableCollectors, ",") {
		switch s := strings.TrimSpace(part); s {
		case "":
		// The names before v0.3.13, which a node may still carry as its veto.
		case "services":
			disabled = append(disabled, "units")
		case "docker":
			disabled = append(disabled, "containers")
		default:
			disabled = append(disabled, s)
		}
	}
	return disabled
}

// buildFactScheduler sets up the collectors. lifetime ends the certificate
// collector's handshakes when the agent stops; waitForHandshakes is for
// -print-facts, which has one batch to show.
func buildFactScheduler(lifetime context.Context, nodeID, disableCollectors, certTargets string, waitForHandshakes bool) *collect.Scheduler {
	roster := &collect.Roster{}
	collectors := []collect.Collector{
		collect.SockMemCollector{},
		&collect.UnitsCollector{Roster: roster},
		collect.ContainersCollector{Roster: roster},
		&collect.CertCollector{
			Roster: roster, Targets: collect.ParseCertTargets(certTargets),
			Lifetime: lifetime, Wait: waitForHandshakes,
		},
	}
	return collect.NewScheduler(collect.SchedulerOptions{
		NodeID:     nodeID,
		Runner:     collect.Runner(guardreality.RunBoundedCommand),
		Disabled:   disabledCollectors(disableCollectors),
		Collectors: collectors,
	})
}

func runFactLoop(ctx context.Context, config func() agentConfig, online func() bool, stateDir string) {
	cfg := config()
	if !cfg.ReportFacts || cfg.Level == model.AgentLevelPrivate {
		return
	}
	buffer, err := collect.NewFactBuffer(stateDir)
	if err != nil {
		log.Printf("read fact buffer: %v", err)
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	var sched *collect.Scheduler
	var nodeID string
	for {
		cfg = config()
		if sched == nil || cfg.NodeID != nodeID {
			nodeID = cfg.NodeID
			if err := buffer.Rekey(nodeID, disabledCollectors(cfg.DisableCollectors)); err != nil {
				log.Printf("rekey fact buffer: %v", err)
			}
			sched = buildFactScheduler(ctx, nodeID, cfg.DisableCollectors, cfg.CertTargets, false)
		}
		tick, cancel := context.WithTimeout(ctx, factReportTimeout)
		reportHostFacts(tick, cfg, sched, buffer, online())
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Scan before attempting delivery so a slow reconnect cannot change the
// capture instant or consume the collector's entire time budget.
func reportHostFacts(ctx context.Context, cfg agentConfig, sched *collect.Scheduler, buffer *collect.FactBuffer, online bool) {
	captured := buffer.Capture()
	results := sched.Tick(ctx, true)
	post := func(batch model.FactBatch) bool {
		var ack model.FactBatchAck
		if err := postJSONContext(ctx, cfg.Server+"/api/agent/facts", cfg.Token, batch, &ack); err != nil {
			// Never log a response body: it may echo the rejected input.
			switch status, _ := agentHTTPStatusCode(err); status {
			case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
				log.Printf("dropping rejected %s fact batch (HTTP %d)", batch.Collector, status)
				return true
			default:
				log.Printf("fact report %s failed (HTTP status %d)", batch.Collector, status)
				return false
			}
		}
		if ack.NeedsFull || (ack.StoredHash != "" && ack.StoredHash != batch.Hash) {
			sched.SyncStoredHash(batch.Collector, ack.StoredHash)
		}
		return true
	}
	for online {
		batch, ok := buffer.Front()
		if !ok {
			break
		}
		online = post(batch)
		if online {
			buffer.Remove()
		}
	}
	for _, res := range results {
		if res.Err != nil {
			log.Printf("fact collector %s failed", res.Collector)
			continue
		}
		if !res.Emit {
			continue
		}
		if online {
			online = post(res.Batch)
		}
		if !online {
			// A live-only snapshot has no replay to establish its hash.
			if res.Collector == "sockmem" {
				sched.SyncStoredHash(res.Collector, "")
			} else if err := buffer.Add(res, captured); err != nil {
				log.Printf("buffer %s facts: %v", res.Collector, err)
				sched.SyncStoredHash(res.Collector, "")
			}
		}
	}
	if err := buffer.Flush(); err != nil {
		log.Printf("write fact buffer: %v", err)
	}
}

func buildUsageSampler(cfg agentConfig) *collect.UsageSampler {
	disabled := disabledCollectors(cfg.DisableCollectors)
	if !cfg.ReportFacts || cfg.Level == model.AgentLevelPrivate || slices.Contains(disabled, "usage") {
		return nil
	}
	return &collect.UsageSampler{
		Runner:            collect.Runner(guardreality.RunBoundedCommand),
		DisableKernelNet:  cfg.withholds(model.AgentWithheldMetrics) || slices.Contains(disabled, "kernelnet"),
		DisableUnits:      slices.Contains(disabled, "units"),
		DisableContainers: slices.Contains(disabled, "containers"),
	}
}

func runUsageLoop(ctx context.Context, config func() agentConfig, sampler *collect.UsageSampler) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		cfg := config()
		tick, cancel := context.WithTimeout(ctx, factReportTimeout)
		if report, ok := sampler.Sample(tick, cfg.NodeID, time.Now()); ok {
			if err := postJSONContext(tick, cfg.Server+"/api/agent/usage", cfg.Token, report, nil); err != nil {
				status, _ := agentHTTPStatusCode(err)
				log.Printf("usage report failed (HTTP status %d)", status)
			}
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
