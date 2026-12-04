package wgrefresh

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	keyHome   = "aGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGxvaGU="
	keyStatic = "c3RhdGljc3RhdGljc3RhdGljc3RhdGljc3RhdGljc3Q="
	keyTagged = "dGFnZ2VkdGFnZ2VkdGFnZ2VkdGFnZ2VkdGFnZ2VkdGE="
	keyFresh  = "ZnJlc2hmcmVzaGZyZXNoZnJlc2hmcmVzaGZyZXNoZnI="
)

const sampleConfig = `[Interface]
PrivateKey = xxx
ListenPort = 51820
# Endpoint = ignored.example.com:1 in the interface section

[Peer]
# home router on dynamic DNS
PublicKey = ` + keyHome + `
Endpoint = home.dyn.example.net:51820
AllowedIPs = 10.8.0.2/32

[Peer]
PublicKey = ` + keyStatic + `
Endpoint = 203.0.113.9:51820

[Peer]
PublicKey = ` + keyTagged + `
# lattice-endpoint: edge.example.org:4500
Endpoint = 198.51.100.4:4500 # resolved at deploy time

[Peer]
PublicKey = ` + keyFresh + `
Endpoint = fresh.example.net:51820

[Peer]
PublicKey = not-a-key
Endpoint = bad.example.net:51820
`

func TestParseConfigFindsNamedEndpoints(t *testing.T) {
	peers := ParseConfig([]byte(sampleConfig))
	want := []Peer{
		{keyHome, "home.dyn.example.net", "51820"},
		{keyTagged, "edge.example.org", "4500"},
		{keyFresh, "fresh.example.net", "51820"},
	}
	if len(peers) != len(want) {
		t.Fatalf("peers = %+v", peers)
	}
	for i := range want {
		if peers[i] != want[i] {
			t.Fatalf("peer %d = %+v, want %+v", i, peers[i], want[i])
		}
	}
}

type fakeWG struct {
	endpoints  string
	handshakes string
	sets       [][]string
	setErr     error
}

func (f *fakeWG) run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name != "wg" {
		return nil, errors.New("unexpected binary " + name)
	}
	switch {
	case len(args) == 3 && args[0] == "show" && args[2] == "endpoints":
		return []byte(f.endpoints), nil
	case len(args) == 3 && args[0] == "show" && args[2] == "latest-handshakes":
		return []byte(f.handshakes), nil
	case len(args) > 0 && args[0] == "set":
		f.sets = append(f.sets, args)
		return nil, f.setErr
	}
	return nil, errors.New("unexpected args " + strings.Join(args, " "))
}

func TestOnceUpdatesOnlyMovedStalePeers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wg0.conf")
	if err := os.WriteFile(path, []byte(sampleConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	stale := strconv.FormatInt(now.Add(-5*time.Minute).Unix(), 10)
	fresh := strconv.FormatInt(now.Add(-30*time.Second).Unix(), 10)
	wg := &fakeWG{
		endpoints: keyHome + "\t192.0.2.10:51820\n" +
			keyStatic + "\t203.0.113.9:51820\n" +
			keyTagged + "\t198.51.100.4:4500\n" +
			keyFresh + "\t192.0.2.50:51820\n",
		handshakes: keyHome + "\t" + stale + "\n" + keyStatic + "\t0\n" + keyTagged + "\t0\n" + keyFresh + "\t" + fresh + "\n",
	}
	resolved := map[string][]netip.Addr{
		"home.dyn.example.net": {netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.99")},
		"edge.example.org":     {netip.MustParseAddr("198.51.100.4")},
		"fresh.example.net":    {netip.MustParseAddr("192.0.2.77")},
	}
	var resolvedHosts []string
	r := &Refresher{
		Interface: "wg0", ConfigPath: path, Run: wg.run, Now: func() time.Time { return now },
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			resolvedHosts = append(resolvedHosts, host)
			return resolved[host], nil
		},
		Logf: func(string, ...any) {},
	}
	updated, err := r.Once(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// home moved and its handshake is stale: updated, keeping IPv4.
	// edge resolves to the address it already has: untouched.
	// fresh handshook 30 s ago: not even resolved.
	if len(updated) != 1 || updated[0] != keyHome {
		t.Fatalf("updated = %v", updated)
	}
	if len(wg.sets) != 1 || strings.Join(wg.sets[0], " ") != "set wg0 peer "+keyHome+" endpoint 192.0.2.99:51820" {
		t.Fatalf("wg set calls = %v", wg.sets)
	}
	for _, h := range resolvedHosts {
		if h == "fresh.example.net" {
			t.Fatal("a peer with a fresh handshake was re-resolved")
		}
	}
}

func TestOnceReportsResolveFailureAndKeepsGoing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wg0.conf")
	if err := os.WriteFile(path, []byte(sampleConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	wg := &fakeWG{endpoints: keyHome + "\t192.0.2.10:51820\n" + keyTagged + "\t(none)\n"}
	r := &Refresher{
		Interface: "wg0", ConfigPath: path, Run: wg.run, Now: time.Now, Logf: func(string, ...any) {},
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "home.dyn.example.net" {
				return nil, errors.New("nxdomain")
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.5")}, nil
		},
	}
	updated, err := r.Once(context.Background())
	if err == nil || !strings.Contains(err.Error(), "home.dyn.example.net") {
		t.Fatalf("err = %v", err)
	}
	if len(updated) != 1 || updated[0] != keyTagged {
		t.Fatalf("updated = %v", updated)
	}
}

func TestNewRefusesBadInterfaceName(t *testing.T) {
	for _, name := range []string{"", "../etc", "wg0 ; rm", "averyveryverylongname"} {
		if _, err := New(name); err == nil {
			t.Errorf("New(%q) accepted", name)
		}
	}
	if _, err := New("wg0"); err != nil {
		t.Fatal(err)
	}
}
