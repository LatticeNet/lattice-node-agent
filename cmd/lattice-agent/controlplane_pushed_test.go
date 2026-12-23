package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func fallbackFileExists(t *testing.T, dir, name string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(dir, name))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

func TestPushedFallbacksAreIgnoredByDefault(t *testing.T) {
	dir := t.TempDir()
	if err := saveFallbackServers(dir, []string{"https://stored.example"}); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(filepath.Join(dir, fallbackServersFile))
	if err != nil {
		t.Fatal(err)
	}
	// A file of this name beside it is not the agent's.
	if err := os.WriteFile(filepath.Join(dir, fallbackServersFile+".ignored"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := agentConfig{Server: "https://a.example", NodeID: "node-a", FallbackServers: "https://local.example"}
	text := captureLog(t, func() { cfg.planes = openControlPlanes(cfg, dir) })
	if strings.Count(text, fallbackServersFile) != 1 || !strings.Contains(text, acceptPushedFallbacksEnv+"=1") {
		t.Fatalf("the log does not say once that the stored list is ignored and how to accept it: %q", text)
	}
	want := []string{"https://a.example", "https://local.example"}
	if got := cfg.planes.servers(); !reflect.DeepEqual(got, want) {
		t.Fatalf("servers at start = %v, want %v", got, want)
	}
	applyAgentConfigForTest(&cfg, []string{"https://pushed.example"})
	applyAgentConfigForTest(&cfg, nil)
	if got := cfg.planes.servers(); !reflect.DeepEqual(got, want) {
		t.Fatalf("servers after a push = %v, want %v", got, want)
	}
	// An agent that reads the file, such as an earlier version, finds it as it was.
	for name, want := range map[string]string{fallbackServersFile: string(stored), fallbackServersFile + ".ignored": "other"} {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != want {
			t.Fatalf("%s = %q, %v, want it unchanged", name, got, err)
		}
	}
	if got := openControlPlanes(cfg, dir).servers(); !reflect.DeepEqual(got, want) {
		t.Fatalf("servers after a restart = %v, want %v", got, want)
	}
}

func TestAcceptedPushedFallbacksAreStoredAndClearedByAnEmptyList(t *testing.T) {
	dir := t.TempDir()
	cfg := agentConfig{Server: "https://a.example", NodeID: "node-a", AcceptPushedFallbacks: true}
	cfg.planes = openControlPlanes(cfg, dir)
	applyAgentConfigForTest(&cfg, []string{"https://pushed.example"})

	restarted := openControlPlanes(cfg, dir)
	if got := restarted.servers(); !reflect.DeepEqual(got, []string{"https://a.example", "https://pushed.example"}) {
		t.Fatalf("servers after a restart = %v", got)
	}
	restarted.setActive("https://pushed.example")
	cfg.planes = restarted
	applyAgentConfigForTest(&cfg, nil)
	if got := restarted.servers(); !reflect.DeepEqual(got, []string{"https://a.example"}) {
		t.Fatalf("servers after an empty list = %v", got)
	}
	if got := restarted.current(); got != "https://a.example" {
		t.Fatalf("still using %s after it was cleared", got)
	}
	if fallbackFileExists(t, dir, fallbackServersFile) {
		t.Fatal("an empty list left the stored one in place")
	}
	// The same list again after a clear is a new list.
	applyAgentConfigForTest(&cfg, []string{"https://pushed.example"})
	if got := restarted.servers(); len(got) != 2 || !fallbackFileExists(t, dir, fallbackServersFile) {
		t.Fatalf("servers after a new push = %v", got)
	}
}
