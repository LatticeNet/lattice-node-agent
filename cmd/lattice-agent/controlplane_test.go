package main

import (
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestJitterBackoffDoublesCapsAndJitters(t *testing.T) {
	for _, tc := range []struct {
		rand    float64
		attempt int
		want    time.Duration
	}{
		{0.5, 0, time.Second},
		{0.5, 1, 2 * time.Second},
		{0.5, 4, 16 * time.Second},
		{0.5, 5, 30 * time.Second},
		{0.5, 100, 30 * time.Second},
		{0, 0, 800 * time.Millisecond},
		{0.999999, 5, 30*time.Second + 6*time.Second},
		{0, 5, 24 * time.Second},
	} {
		b := newReconnectBackoff()
		b.rand = func() float64 { return tc.rand }
		got := b.delay(tc.attempt)
		if diff := got - tc.want; diff > time.Millisecond || diff < -time.Millisecond {
			t.Errorf("delay(%d) with rand %v = %s, want %s", tc.attempt, tc.rand, got, tc.want)
		}
	}
	b := newReconnectBackoff()
	for range 200 {
		d := b.delay(10)
		if d < 24*time.Second || d > 36*time.Second {
			t.Fatalf("jittered cap delay %s outside 30s +/-20%%", d)
		}
	}
}

func TestNormalizeFallbackServersValidatesAndDedupes(t *testing.T) {
	got := normalizeFallbackServers([]string{
		" https://backup.example.net/ ",
		"https://lattice.example.com",       // the primary
		"https://backup.example.net",        // duplicate
		"http://plain.example.net",          // cleartext to a remote host
		"https://user:pw@cred.example.net",  // credentials
		"https://backup.example.net/subdir", // non-origin path
		"https://169.254.169.254",           // link-local metadata SSRF
		"ftp://x.example.net",
		"",
		"http://127.0.0.1:8088", // loopback refused when primary is remote
	}, "https://lattice.example.com", false)
	want := []string{"https://backup.example.net"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalized = %v, want %v", got, want)
	}

	// Loopback fallback is permitted when the primary itself is loopback.
	local := normalizeFallbackServers([]string{"http://127.0.0.1:8089"}, "http://127.0.0.1:8088", false)
	if !reflect.DeepEqual(local, []string{"http://127.0.0.1:8089"}) {
		t.Fatalf("local normalized = %v", local)
	}
}

func TestControlPlanesRotateAndBackOffOnlyAfterAllFail(t *testing.T) {
	c := newControlPlanes("https://a.example", []string{"https://b.example"}, []string{"https://c.example"}, "", false)
	c.backoff.rand = func() float64 { return 0.5 }
	if got := c.servers(); !reflect.DeepEqual(got, []string{"https://a.example", "https://b.example", "https://c.example"}) {
		t.Fatalf("servers = %v", got)
	}
	down := &url.Error{Op: "Get", URL: "x", Err: errors.New("dial tcp: no such host")}
	now := time.Unix(0, 0)
	steps := []struct {
		server string
		wait   time.Duration
	}{
		{"https://b.example", 0},
		{"https://c.example", 0},
		{"https://a.example", time.Second},
		{"https://b.example", 2 * time.Second},
	}
	for i, want := range steps {
		server, wait := c.afterCycle(down, now, nil)
		if server != want.server || wait != want.wait {
			t.Fatalf("failure %d: next %s wait %s, want %s %s", i+1, server, wait, want.server, want.wait)
		}
	}
	// A refusal is an answer: the agent stays where it is.
	refused := &agentHTTPStatusError{statusCode: http.StatusForbidden, err: errors.New("forbidden")}
	if server, wait := c.afterCycle(refused, now, nil); server != "https://b.example" || wait != 0 {
		t.Fatalf("after 403: %s %s", server, wait)
	}
	// A 5xx is not: the next cycle moves on, without backoff since the
	// failure count was reset.
	bad := &agentHTTPStatusError{statusCode: http.StatusBadGateway, err: errors.New("bad gateway")}
	if server, wait := c.afterCycle(bad, now, nil); server != "https://c.example" || wait != 0 {
		t.Fatalf("after 502: %s %s", server, wait)
	}
}

func TestControlPlanesReturnToPrimaryWhenItAnswers(t *testing.T) {
	c := newControlPlanes("https://a.example", []string{"https://b.example"}, nil, "", false)
	c.setActive("https://b.example")
	probes := 0
	primaryUp := false
	probe := func(server string) error {
		probes++
		if server != "https://a.example" {
			t.Fatalf("probed %s", server)
		}
		if primaryUp {
			return nil
		}
		return errors.New("down")
	}
	now := time.Unix(1_000_000, 0)
	if server, _ := c.afterCycle(nil, now, probe); server != "https://b.example" || probes != 1 {
		t.Fatalf("first recheck: %s probes %d", server, probes)
	}
	// Within the recheck interval the primary is not asked again.
	if _, _ = c.afterCycle(nil, now.Add(time.Minute), probe); probes != 1 {
		t.Fatalf("rechecked too soon: probes %d", probes)
	}
	primaryUp = true
	if server, _ := c.afterCycle(nil, now.Add(primaryRecheckInterval), probe); server != "https://a.example" {
		t.Fatalf("did not return to primary: %s", server)
	}
}

func TestFallbackServersPersistAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	c := newControlPlanes("https://a.example", nil, nil, dir, false)
	c.applyPushed(nil) // a server without the field changes nothing
	if _, err := os.Stat(filepath.Join(dir, fallbackServersFile)); !os.IsNotExist(err) {
		t.Fatalf("empty push wrote a file: %v", err)
	}
	c.applyPushed([]string{"https://b.example/", "http://evil.example"})
	info, err := os.Stat(filepath.Join(dir, fallbackServersFile))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("%s mode %04o", fallbackServersFile, perm)
	}
	loaded, err := loadFallbackServers(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded, []string{"https://b.example"}) {
		t.Fatalf("persisted = %v", loaded)
	}
	// A restart with the primary's DNS down still knows the fallback.
	restarted := newControlPlanes("https://a.example", nil, loaded, dir, false)
	if got := restarted.servers(); !reflect.DeepEqual(got, []string{"https://a.example", "https://b.example"}) {
		t.Fatalf("servers after restart = %v", got)
	}
}

func TestApplyAgentConfigMergesPushedFallbacks(t *testing.T) {
	dir := t.TempDir()
	cfg := agentConfig{Server: "https://a.example", NodeID: "node-a", LogStateDir: dir}
	cfg.planes = newControlPlanes(cfg.Server, []string{"https://b.example"}, nil, dir, false)
	applyAgentConfigForTest(&cfg, []string{"https://c.example", "https://b.example"})
	if got := cfg.planes.servers(); !reflect.DeepEqual(got, []string{"https://a.example", "https://b.example", "https://c.example"}) {
		t.Fatalf("servers = %v", got)
	}
}

// helloWithFailover keeps going until a control plane takes hello, trying
// every URL each round and backing off between rounds; it never exits the
// process.
func TestHelloWithFailoverRotatesUntilAccepted(t *testing.T) {
	cfg := agentConfig{Server: "https://a.example", NodeID: "node-a"}
	planes := newControlPlanes(cfg.Server, []string{"https://b.example"}, nil, "", false)
	planes.backoff.rand = func() float64 { return 0.5 }
	var tried []string
	var waits []time.Duration
	hello := func(c agentConfig) error {
		tried = append(tried, c.Server)
		if len(tried) == 5 {
			return nil
		}
		return errors.New("connection refused")
	}
	ok := helloWithFailover(&cfg, planes, newLoopHealth(nil), hello, func(d time.Duration) bool {
		waits = append(waits, d)
		return true
	})
	if !ok {
		t.Fatal("failover gave up")
	}
	wantTried := []string{"https://a.example", "https://b.example", "https://a.example", "https://b.example", "https://a.example"}
	if !reflect.DeepEqual(tried, wantTried) {
		t.Fatalf("tried = %v", tried)
	}
	if !reflect.DeepEqual(waits, []time.Duration{time.Second, 2 * time.Second}) {
		t.Fatalf("waits = %v", waits)
	}
	if cfg.Server != "https://a.example" || planes.current() != "https://a.example" {
		t.Fatalf("active = %s / %s", cfg.Server, planes.current())
	}

	// A stop request during the wait ends it.
	cfg.Server = "https://a.example"
	if helloWithFailover(&cfg, planes, newLoopHealth(nil), func(agentConfig) error { return errors.New("down") }, func(time.Duration) bool { return false }) {
		t.Fatal("failover reported success after a stop")
	}
}
