package main

import (
	"os"
	"path/filepath"
	"reflect"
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
	cfg := agentConfig{Server: "https://a.example", NodeID: "node-a", FallbackServers: "https://local.example"}
	cfg.planes = openControlPlanes(cfg, dir)
	want := []string{"https://a.example", "https://local.example"}
	if got := cfg.planes.servers(); !reflect.DeepEqual(got, want) {
		t.Fatalf("servers at start = %v, want %v", got, want)
	}
	if fallbackFileExists(t, dir, fallbackServersFile) || !fallbackFileExists(t, dir, fallbackServersIgnoredFile) {
		t.Fatal("the stored list was not moved aside")
	}
	applyAgentConfigForTest(&cfg, []string{"https://pushed.example"})
	if got := cfg.planes.servers(); !reflect.DeepEqual(got, want) {
		t.Fatalf("servers after a push = %v, want %v", got, want)
	}
	if fallbackFileExists(t, dir, fallbackServersFile) {
		t.Fatal("an ignored list was stored")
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
