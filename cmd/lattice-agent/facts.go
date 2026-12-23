package main

import (
	"context"
	"io"
	"log"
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

// buildFactScheduler sets up the collectors. lifetime ends the certificate
// collector's handshakes when the agent stops. explain is for -print-facts,
// which has one batch to show: the certificate collector then waits for its
// handshakes, and writes there which services it could not account for.
func buildFactScheduler(lifetime context.Context, nodeID, disableCollectors, certTargets string, explain io.Writer) *collect.Scheduler {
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
	roster := &collect.Roster{}
	units := &collect.UnitsCollector{Roster: roster}
	collectors := []collect.Collector{
		collect.KernelNetCollector{},
		collect.SockMemCollector{},
		units,
		collect.ContainersCollector{Roster: roster},
		&collect.CertCollector{
			Roster: roster, Units: units, Targets: collect.ParseCertTargets(certTargets),
			Lifetime: lifetime, Wait: explain != nil, Explain: explain,
		},
	}
	return collect.NewScheduler(collect.SchedulerOptions{
		NodeID:     nodeID,
		Runner:     collect.Runner(guardreality.RunBoundedCommand),
		Disabled:   disabled,
		Collectors: collectors,
	})
}

// reportHostFacts ticks the cadence-aware collector scheduler and posts only
// changed batches (or hash-only TTL keepalives) to POST /api/agent/facts.
// A server returning needs_full=true triggers a full resend on the next tick.
func reportHostFacts(ctx context.Context, cfg agentConfig, sched *collect.Scheduler) error {
	if !cfg.ReportFacts || sched == nil {
		return nil
	}
	results := sched.Tick(ctx, true)
	var firstErr error
	for _, res := range results {
		if res.Err != nil {
			log.Printf("fact collector %s error: %v", res.Collector, res.Err)
			if firstErr == nil {
				firstErr = res.Err
			}
			continue
		}
		if !res.Emit {
			continue
		}
		var ack model.FactBatchAck
		if err := postJSONContext(ctx, cfg.Server+"/api/agent/facts", cfg.Token, res.Batch, &ack); err != nil {
			sched.MarkUnsent(res.Collector)
			log.Printf("fact report %s failed: %v", res.Collector, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if ack.NeedsFull || (ack.StoredHash != "" && ack.StoredHash != res.Batch.Hash) {
			sched.SyncStoredHash(res.Collector, ack.StoredHash)
		}
	}
	return firstErr
}
