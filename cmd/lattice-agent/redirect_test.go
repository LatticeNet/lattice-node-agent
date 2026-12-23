package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
)

// newRedirectTarget is another server on the same host. It counts what
// reaches it.
func newRedirectTarget(t *testing.T) (url string, hits *atomic.Int64) {
	t.Helper()
	hits = &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(server.Close)
	return server.URL, hits
}

func assertRedirectRefused(t *testing.T, err error, target string) {
	t.Helper()
	if err == nil {
		t.Fatal("a redirect is not an error")
	}
	if text := err.Error(); !strings.Contains(text, "307 Temporary Redirect") || !strings.Contains(text, "not followed") || strings.Contains(text, target) {
		t.Fatalf("error = %q, want the status, that it was not followed, and no target", text)
	}
}

// The whole agent, at each level, with a redirect as the answer of each
// endpoint it calls: nothing reaches the redirect's target.
func TestAgentProcessFollowsNoRedirect(t *testing.T) {
	reports := []string{"/api/agent/debug-events", "/api/agent/metrics", "/api/agent/task-result", "/api/agent/control/stream"}
	for _, tc := range []struct {
		name       string
		redirected []string
		env        []string
	}{
		{"hello", []string{"/api/agent/hello"}, nil},
		{"config", []string{"/api/agent/config"}, nil},
		{"polls", []string{"/api/agent/tasks", "/api/agent/monitors", "/api/agent/log-sources", "/api/agent/trace-config", "/api/agent/terminal/sessions"}, nil},
		{"reports", append([]string{"/api/agent/terminal/sessions/*"}, reports...), nil},
		{"terminal stream", append([]string{"/api/agent/terminal/stream"}, reports...), []string{"LATTICE_TERMINAL_TRANSPORT=stream"}},
		{"observe", []string{"/api/agent/config", "/api/agent/metrics"}, []string{"LATTICE_LEVEL=observe"}},
		{"private hello", []string{"/api/agent/hello"}, []string{"LATTICE_LEVEL=private"}},
		{"private heartbeat", []string{"/api/agent/metrics"}, []string{"LATTICE_LEVEL=private"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, hits := newRedirectTarget(t)
			server := newOfferingServer(t)
			server.everyOrder(t)
			server.mu.Lock()
			server.redirect, server.redirected = target, tc.redirected
			server.mu.Unlock()
			agent := startAgentProcess(t, server, append(tc.env, "LATTICE_AGENT_DEBUG=1")...)
			for _, path := range tc.redirected {
				waitFor(t, "two calls of "+path, func() bool {
					n := len(server.received(path))
					return n >= 2 || n == 1 && (path == "/api/agent/task-result" || path == "/api/agent/control/stream")
				})
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("%d requests reached the redirect's target", n)
			}
			waitFor(t, "the reason in the log", func() bool { return strings.Contains(agent.out.String(), "not followed") })
			if strings.Contains(agent.out.String(), target) {
				t.Error("the log names the redirect's target")
			}
		})
	}
}

func TestRedirectOfASocketIsAnErrorWithItsStatus(t *testing.T) {
	target, hits := newRedirectTarget(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	cfg := agentConfig{Server: server.URL, NodeID: "node-a", Token: "token-a"}
	assertRedirectRefused(t, newTerminalManager(cfg, nil).runControlOnce(t.Context()), target)
	runner := &terminalRunner{cfg: cfg, session: model.TerminalSession{ID: "term-1"}}
	_, err := runner.dialTerminalStream(t.Context())
	assertRedirectRefused(t, err, target)
	assertRedirectRefused(t, selfcheckControlPlane(server.URL), target)
	if hits.Load() != 0 {
		t.Error("the target was called")
	}
}

// A redirect is not the control plane's answer, so the agent goes on to its
// own fallback.
func TestRedirectMovesOnToTheFallback(t *testing.T) {
	target, _ := newRedirectTarget(t)
	primary := httptest.NewServer(http.RedirectHandler(target, http.StatusTemporaryRedirect))
	defer primary.Close()
	cfg := agentConfig{Server: primary.URL, NodeID: "node-a", Token: "token-a", FallbackServers: "http://127.0.0.1:1"}
	cfg.planes = openControlPlanes(cfg, "")
	_, err := fetchAgentConfig(cfg)
	assertRedirectRefused(t, err, target)
	next, _ := cfg.planes.afterCycle(err, cfg.planes.lastPrimaryAt, nil)
	if want := cfg.planes.servers(); !slices.Contains(want[1:], next) {
		t.Fatalf("next server = %s, want the fallback", next)
	}
}
