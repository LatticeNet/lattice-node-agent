package singboxstatsapi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfigs(t *testing.T, bodies ...string) []string {
	t.Helper()
	dir := t.TempDir()
	var files []string
	for i, body := range bodies {
		path := filepath.Join(dir, string(rune('a'+i))+".json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, path)
	}
	return files
}

const (
	clashOn  = `{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","secret":"s3cret"}}}`
	exitOnly = `{"inbounds":[{"type":"vless","tag":"vless-reality-exit","listen":"::"},{"type":"direct","tag":"local-dns-in","listen":"127.0.0.1"}]}`
)

func TestDiscoverClashNamesTheOnlyPublicInbound(t *testing.T) {
	// The API and the inbounds can sit in different files of one core.
	got, err := DiscoverClash(writeConfigs(t, exitOnly, clashOn))
	if err != nil {
		t.Fatal(err)
	}
	if got.Addr != "127.0.0.1:9090" || got.Secret != "s3cret" || got.Inbound != "vless-reality-exit" || got.Ambiguous != "" {
		t.Fatalf("result: addr=%s inbound=%s ambiguous=%s", got.Addr, got.Inbound, got.Ambiguous)
	}
}

func TestDiscoverClashRefusesToGuessTheInbound(t *testing.T) {
	for name, other := range map[string]string{
		"second inbound": `{"inbounds":[{"type":"hysteria2","tag":"hy2","listen":"::"}]}`,
		"endpoint":       `{"endpoints":[{"type":"wireguard","tag":"wg"}]}`,
		// Behind nginx stream on 443, so its traffic is not the exit's.
		"fronted inbound": `{"inbounds":[{"type":"vless","tag":"reality","listen":"127.0.0.1"}]}`,
	} {
		got, err := DiscoverClash(writeConfigs(t, exitOnly, clashOn, other))
		if err != nil || got.Inbound != "" || !strings.Contains(got.Ambiguous, "2 public inbounds") {
			t.Fatalf("%s: %+v ambiguous=%q err=%v", name, got, got.Ambiguous, err)
		}
	}
	tun := `{"inbounds":[{"type":"tun","tag":"tun-in"}]}`
	if got, err := DiscoverClash(writeConfigs(t, exitOnly, clashOn, tun)); err != nil || got.Inbound != "" || !strings.Contains(got.Ambiguous, "tun inbound") {
		t.Fatalf("tun traffic must not be charged to the line: %+v ambiguous=%q err=%v", got, got.Ambiguous, err)
	}
	// A client-mode core has no line, so it reports nothing at all.
	if got, err := DiscoverClash(writeConfigs(t, clashOn, tun)); err != nil || got != (ClashResult{}) {
		t.Fatalf("a client-mode core must be a clean miss: %+v %v", got, err)
	}
	// An unread file may hold another inbound.
	got, err := DiscoverClash(writeConfigs(t, exitOnly, clashOn, `{"secret":"do-not-quote"`))
	if err == nil || got.Addr != "" || strings.Contains(err.Error(), "do-not-quote") {
		t.Fatalf("an undecodable file must refuse without quoting it: %+v %v", got, err)
	}
}

func TestDiscoverClashOffAndNonLoopback(t *testing.T) {
	// The state of an exit whose binary has the API but whose config does not.
	if got, err := DiscoverClash(writeConfigs(t, exitOnly, `{not json`)); err != nil || got != (ClashResult{}) {
		t.Fatalf("no clash_api must be a clean miss: %+v %v", got, err)
	}
	got, err := DiscoverClash(writeConfigs(t, exitOnly, `{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"}}}`))
	if err == nil || got.Addr != "" || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("a non-loopback controller must be refused: %+v %v", got, err)
	}
}
