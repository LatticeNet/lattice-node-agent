package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-node-agent/internal/taskoutbox"
	"github.com/LatticeNet/lattice-sdk/model"
)

func TestParseLevel(t *testing.T) {
	for raw, want := range map[string]string{"": "open", " ": "open", "open": "open", "observe": "observe", " private ": "private"} {
		if got, err := parseLevel(raw); err != nil || got != want {
			t.Errorf("parseLevel(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"Private", "closed", "observe,private", "1"} {
		if got, err := parseLevel(raw); err == nil {
			t.Errorf("parseLevel(%q) = %q, want an error", raw, got)
		}
	}
}

func TestApplyLevelOnlyTakesAway(t *testing.T) {
	allowed := agentConfig{AllowExec: true, AllowRoot: true, AllowTerminal: true, AcceptPushedFallbacks: true, IPMode: "Script", ipScript: "echo 1",
		WGReresolveInterval: time.Minute}
	for _, level := range []string{model.AgentLevelObserve, model.AgentLevelPrivate} {
		cfg := allowed
		cfg.Level = level
		applyLevel(&cfg)
		if cfg.AllowExec || cfg.AllowRoot || cfg.AllowTerminal || cfg.AcceptPushedFallbacks || cfg.ipScript != "" || cfg.IPMode != model.NodeIPModeAuto ||
			!cfg.NoExec || !cfg.NoBeacon || !cfg.NoPrefetch || !cfg.NoLogTail {
			t.Errorf("%s left something open: %+v", level, cfg)
		}
		if wantLookups := level != model.AgentLevelPrivate; (cfg.WGReresolveInterval > 0) != wantLookups {
			t.Errorf("%s: WireGuard peers looked up every %s", level, cfg.WGReresolveInterval)
		}
	}
	open := allowed
	open.Level = model.AgentLevelOpen
	open.NoLogTail = true
	before := open
	applyLevel(&open)
	if !reflect.DeepEqual(open, before) {
		t.Errorf("open changed the flags: %+v", open)
	}
}

func TestObserveIgnoresServerChosenDiscoveryAndDebug(t *testing.T) {
	cfg := agentConfig{Level: model.AgentLevelObserve, NodeID: "node-a", startupIPMode: "auto", startupIPResolvers: "https://local.example"}
	applyAgentConfig(&cfg, model.AgentConfig{
		Debug:    model.AgentDebugConfig{Enabled: true, Collect: true},
		IPConfig: &model.NodeIPConfig{Mode: model.NodeIPModeResolver, Resolvers: []string{"https://pushed.example"}},
	})
	if cfg.IPResolvers != "https://local.example" || cfg.IPMode != model.NodeIPModeResolver {
		t.Errorf("mode %q resolvers %q, want the node's own resolvers", cfg.IPMode, cfg.IPResolvers)
	}
	if cfg.Debug || cfg.DebugCollect {
		t.Error("the server switched debug on")
	}
	applyAgentConfig(&cfg, model.AgentConfig{IPConfig: &model.NodeIPConfig{Mode: "SCRIPT", Script: "id"}})
	if cfg.IPMode != "auto" || cfg.ipScript != "" {
		t.Errorf("mode %q script %q, want the startup settings", cfg.IPMode, cfg.ipScript)
	}
}

// Results already on the node are still delivered; no new task is asked for.
func TestObserveDeliversPendingResultsAndLeasesNothing(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	outbox, err := taskoutbox.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer outbox.Close()
	if _, err := outbox.Begin(model.Task{ID: "task-a", LeaseID: "lease-a", Interpreter: "sh", Script: "true"}); err != nil {
		t.Fatal(err)
	}
	if _, err := outbox.Complete(model.TaskResult{TaskID: "task-a", LeaseID: "lease-a", NodeID: "node-a", FinishedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	cfg := agentConfig{Level: model.AgentLevelObserve, Server: server.URL, NodeID: "node-a", Token: "token-a"}
	tasks, err := pollTasks(cfg, outbox, nil)
	if err != nil || len(tasks) != 0 {
		t.Fatalf("poll = %v, %v", tasks, err)
	}
	if !slices.Equal(paths, []string{"/api/agent/task-result"}) {
		t.Fatalf("requests = %v", paths)
	}
}

func assertPrivateBody(t *testing.T, raw string) {
	t.Helper()
	got := decodeBody(t, raw)
	withheld := []any{}
	for _, item := range model.AgentWithheldAt(model.AgentLevelPrivate) {
		withheld = append(withheld, item)
	}
	want := map[string]any{
		"node_id": "node-a", "version": version, "level": "private", "withheld": withheld,
		"host_facts": map[string]any{"os": runtime.GOOS},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("private body = %s", raw)
	}
}

// The private loop does not come near the WireGuard refresh, even when a
// setting asks for it.
func TestPrivateLoopRunsNoWireGuardRefresh(t *testing.T) {
	asked := false
	original := wgRefreshAvailable
	wgRefreshAvailable = func(string) bool { asked = true; return false }
	defer func() { wgRefreshAvailable = original }()
	server := newPlaneStub(t)
	cfg := agentConfig{Level: model.AgentLevelPrivate, Server: server.URL, NodeID: "node-a", Token: "token-a", WGReresolveInterval: time.Minute}
	cfg.planes = openControlPlanes(cfg, "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runPrivate(ctx, cfg, 5*time.Millisecond)
	}()
	waitFor(t, "beats", func() bool { return server.count("/api/agent/metrics") >= 3 })
	cancel()
	<-done
	if asked {
		t.Error("the private loop looked for WireGuard peers to refresh")
	}
	startWGRefresh(context.Background(), cfg)
	if !asked {
		t.Error("the refresh of the other levels does not ask")
	}
}

// planeStub is a control plane that can be switched off; it records paths.
type planeStub struct {
	*httptest.Server
	mu    sync.Mutex
	down  bool
	paths []string
}

func newPlaneStub(t *testing.T) *planeStub {
	t.Helper()
	p := &planeStub{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		p.paths = append(p.paths, r.URL.Path)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *planeStub) setDown(down bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = down
}

func (p *planeStub) count(path string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, got := range p.paths {
		if got == path {
			n++
		}
	}
	return n
}

// The private loop keeps to its two endpoints while it moves to a local
// fallback and back to the primary.
func TestPrivateLoopFailsOverWithTwoEndpoints(t *testing.T) {
	primary, fallback := newPlaneStub(t), newPlaneStub(t)
	cfg := agentConfig{Level: model.AgentLevelPrivate, Server: primary.URL, FallbackServers: fallback.URL, NodeID: "node-a", Token: "token-a"}
	cfg.planes = openControlPlanes(cfg, "")
	cfg.planes.backoff.min, cfg.planes.backoff.max = time.Millisecond, 5*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runPrivate(ctx, cfg, 5*time.Millisecond)
	}()
	defer func() {
		cancel()
		<-done
		for _, p := range []*planeStub{primary, fallback} {
			for _, path := range p.paths {
				if path != "/api/agent/hello" && path != "/api/agent/metrics" {
					t.Errorf("the private loop called %s", path)
				}
			}
		}
	}()
	waitFor(t, "beats to the primary", func() bool { return primary.count("/api/agent/metrics") >= 3 })
	if n := primary.count("/api/agent/hello"); n != 1 {
		t.Errorf("%d hellos before anything failed, want 1", n)
	}
	primary.setDown(true)
	waitFor(t, "beats to the fallback", func() bool { return fallback.count("/api/agent/metrics") >= 3 })
	beats := primary.count("/api/agent/metrics")
	primary.setDown(false)
	waitFor(t, "beats to the primary again", func() bool { return primary.count("/api/agent/metrics") >= beats+3 })
}
