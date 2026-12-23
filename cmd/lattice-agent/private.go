package main

import (
	"context"
	"log"
	"runtime"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// privatePayload is the whole hello and heartbeat body of a node of level
// private, beside the node ID every body carries.
func privatePayload(cfg agentConfig) map[string]any {
	payload := map[string]any{
		"version":    version,
		"host_facts": model.HostFacts{OS: runtime.GOOS},
	}
	addLevelReport(payload, cfg)
	return payload
}

// runPrivate is the agent of a node of level private, until ctx ends: a hello,
// then a heartbeat every interval. It calls /api/agent/hello and
// /api/agent/metrics and no other endpoint. It is a loop of its own, so a step
// added to the work loop of the other levels does not reach a private node.
func runPrivate(ctx context.Context, cfg agentConfig, interval time.Duration) {
	health := newLoopHealth(nil)
	if err := sdNotify("READY=1"); err == nil {
		log.Printf("lattice-agent notified systemd: ready")
	}
	if wd := armWatchdog(sdNotify); wd > 0 {
		go runWatchdog(ctx, health, wd, loopStallBound(interval), sdNotify)
	}
	startWGRefresh(ctx, cfg)
	log.Printf("lattice-agent level=%s: sending a hello and a heartbeat every %s with the agent version and the OS family, and requesting nothing", cfg.Level, interval)

	hello := func(c agentConfig) error {
		return postAgentJSONContext(ctx, c, "/api/agent/hello", helloPayload(c), nil)
	}
	wait := func(d time.Duration) bool {
		health.waiting()
		return sleepCtx(ctx, d)
	}
	greeted := false
	failures := 0
	helloFrozen := false
	for {
		// The hello finds the control plane that answers, the primary first,
		// so an agent on a fallback returns to the primary by itself.
		frozen := cfg.frozen()
		if failures > 0 || !greeted || frozen != helloFrozen || cfg.Server != cfg.planes.primary {
			if !helloWithFailover(&cfg, cfg.planes, health, hello, wait) {
				return
			}
			helloFrozen = frozen
			if !greeted {
				greeted = true
				if err := writeHealthMarker(version); err != nil {
					log.Printf("warning: health marker not written, an update guard will restore the previous binary: %v", err)
				}
				log.Printf("lattice-agent connected node=%s server=%s level=%s", cfg.NodeID, cfg.Server, cfg.Level)
			}
		}
		err := health.run("heartbeat", func() error {
			beatCtx, cancel := context.WithTimeout(ctx, heartbeatTimeout)
			defer cancel()
			return postAgentJSONContext(beatCtx, cfg, "/api/agent/metrics", metricsPayload(cfg), nil)
		})
		pause := interval
		if err != nil && ctx.Err() == nil {
			log.Printf("metrics error: %v", err)
		}
		if controlPlaneAnswered(err) {
			failures = 0
		} else {
			pause = cfg.planes.backoff.delay(failures)
			failures++
		}
		if !wait(pause) {
			log.Printf("lattice-agent stopping: shutdown signal received")
			_ = sdNotify("STOPPING=1")
			return
		}
	}
}
