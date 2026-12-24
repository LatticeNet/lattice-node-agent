package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-node-agent/internal/sealkey"
	"github.com/LatticeNet/lattice-sdk/model"
)

// applyAgentConfigForTest applies a config that carries only fallbacks.
func applyAgentConfigForTest(cfg *agentConfig, fallbacks []string) {
	applyAgentConfig(cfg, model.AgentConfig{FallbackServers: fallbacks})
}

const canonicalID = "node_abcdefghijklmnop"

func TestFetchedCanonicalNodeIDIsPersistedAndUsed(t *testing.T) {
	dir := t.TempDir()
	originalClient := httpClient
	t.Cleanup(func() { httpClient = originalClient })
	var queried []string
	httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		queried = append(queried, r.URL.Query().Get("node_id"))
		return testResponse(http.StatusOK, `{"canonical_node_id":"`+canonicalID+`"}`), nil
	})}
	cfg := agentConfig{Server: "https://lattice.example", NodeID: "[team-a]-legacy", Token: "t", LogStateDir: dir}
	remote, err := fetchAgentConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	applyAgentConfig(&cfg, remote)
	if cfg.NodeID != canonicalID {
		t.Fatalf("active node id = %q", cfg.NodeID)
	}
	if _, err := fetchAgentConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if len(queried) != 2 || queried[0] != "[team-a]-legacy" || queried[1] != canonicalID {
		t.Fatalf("config polls used node ids %v", queried)
	}
	info, err := os.Stat(filepath.Join(dir, canonicalNodeIDFile))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("%s mode %04o", canonicalNodeIDFile, perm)
	}
	// Every later body carries the canonical id.
	payload := map[string]any{}
	httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_ = json.NewDecoder(r.Body).Decode(&payload)
		return testResponse(http.StatusOK, `{}`), nil
	})}
	if err := reportMetrics(cfg); err != nil {
		t.Fatal(err)
	}
	if payload["node_id"] != canonicalID {
		t.Fatalf("heartbeat node_id = %v", payload["node_id"])
	}
	// The next start loads it over the flag.
	if got := startupNodeID("[team-a]-legacy", dir); got != canonicalID {
		t.Fatalf("startup node id = %q", got)
	}
}

func TestCanonicalNodeIDRefusals(t *testing.T) {
	dir := t.TempDir()
	cfg := agentConfig{NodeID: "door-1", LogStateDir: dir}
	for _, bad := range []string{"", "door-1", "has/slash", "_leading", "with space"} {
		if adoptCanonicalNodeID(&cfg, bad) || cfg.NodeID != "door-1" {
			t.Fatalf("adopted %q", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, canonicalNodeIDFile)); !os.IsNotExist(err) {
		t.Fatalf("a refused id was persisted: %v", err)
	}
	// An ID that cannot be persisted is not adopted either: the agent would
	// otherwise go back to the legacy ID at the next start.
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.LogStateDir = filepath.Join(blocked, "state")
	if adoptCanonicalNodeID(&cfg, canonicalID) || cfg.NodeID != "door-1" {
		t.Fatal("adopted an id it could not persist")
	}
}

func TestStartupNodeIDIgnoresInvalidFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, canonicalNodeIDFile), []byte("bad/id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := startupNodeID("door-1", dir); got != "door-1" {
		t.Fatalf("startup node id = %q", got)
	}
	if got := startupNodeID("door-1", ""); got != "door-1" {
		t.Fatalf("no state dir: %q", got)
	}
}

func TestHelloAndHeartbeatCarrySealPublicKey(t *testing.T) {
	key, _, err := sealkey.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := agentConfig{NodeID: "n1", SealPublicKey: key.PublicKey()}
	for name, body := range map[string]map[string]any{"hello": helloPayload(cfg), "heartbeat": metricsPayload(cfg)} {
		if body["seal_public_key"] != key.PublicKey() {
			t.Fatalf("%s seal_public_key = %v", name, body["seal_public_key"])
		}
	}
	if _, ok := helloPayload(agentConfig{NodeID: "n1"})["seal_public_key"]; ok {
		t.Fatal("hello without a seal key sent an empty seal_public_key")
	}
}

func TestTerminalDialersHonourProxyEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
	t.Setenv("NO_PROXY", "")
	for name, proxy := range map[string]func(*http.Request) (*url.URL, error){
		"control": terminalControlDialer().Proxy,
		"stream":  terminalStreamDialer().Proxy,
	} {
		if proxy == nil {
			t.Fatalf("%s dialer has no proxy func", name)
		}
		// The websocket dialer asks with the https form of a wss URL.
		req, _ := http.NewRequest(http.MethodGet, "https://lattice.example/api/agent/control/stream", nil)
		got, err := proxy(req)
		if err != nil || got == nil || !strings.Contains(got.Host, "proxy.example:3128") {
			t.Fatalf("%s dialer proxy = %v, %v", name, got, err)
		}
	}
}
