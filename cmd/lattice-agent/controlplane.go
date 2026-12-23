package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LatticeNet/lattice-node-agent/internal/statefile"
)

// Control-plane failover. The agent talks to one control plane at a time:
// its -server, or, when that stops answering, the next of its fallback URLs.
// Fallbacks come from -fallback-servers. A node that sets
// LATTICE_ACCEPT_PUSHED_FALLBACKS=1 also takes the list in the server's agent
// config, and keeps it in its state directory so that a reboot while the
// primary name does not resolve still reaches a fallback.

const (
	fallbackServersFile = "fallback-servers.json"
	// fallbackServersIgnoredFile is where a stored list goes on a node that
	// does not accept pushed fallbacks. The agent never reads it.
	fallbackServersIgnoredFile = fallbackServersFile + ".ignored"
	acceptPushedFallbacksEnv   = "LATTICE_ACCEPT_PUSHED_FALLBACKS"

	maxFallbackServers     = 8
	maxFallbackServersFile = 16 << 10
	// primaryRecheckInterval is how often an agent running on a fallback
	// asks the primary's /api/health whether it can go back.
	primaryRecheckInterval = 5 * time.Minute
)

type fallbackServersDoc struct {
	FallbackServers []string `json:"fallback_servers"`
}

// controlPlanes holds the ordered control-plane URLs and which one is in
// use. Only the main goroutine changes it; the mutex keeps copies of
// agentConfig that share the pointer race-free.
type controlPlanes struct {
	mu            sync.Mutex
	primary       string
	configured    []string // -fallback-servers
	pushed        []string // the server's list, persisted in the state dir
	lastRemote    []string // the raw list last sent, so an unchanged one is not re-validated or re-logged
	pushedSeen    bool     // lastRemote holds a list the server sent, which may be empty
	active        string
	failures      int
	lastPrimaryAt time.Time
	stateDir      string
	allowInsecure bool
	backoff       jitterBackoff
	// ignorePushed drops every list the server sends. openControlPlanes sets
	// it on a node that does not accept them.
	ignorePushed bool
}

// openControlPlanes builds the rotation for a starting agent. The stored list
// of pushed fallbacks is used only where the node accepts them; elsewhere it
// is moved aside.
func openControlPlanes(cfg agentConfig, stateDir string) *controlPlanes {
	var persisted []string
	if cfg.AcceptPushedFallbacks {
		var err error
		if persisted, err = loadFallbackServers(stateDir); err != nil {
			log.Printf("warning: ignoring persisted fallback control-plane URLs: %v", err)
		}
	} else if moved, err := setAsideFallbackServers(stateDir); err != nil {
		log.Printf("warning: stored fallback control-plane URLs are not used, but could not be moved aside: %v", err)
	} else if moved {
		log.Printf("control plane: stored fallback URLs moved to %s and not used; set %s=1 to accept the server's list", fallbackServersIgnoredFile, acceptPushedFallbacksEnv)
	}
	planes := newControlPlanes(cfg.Server, splitComma(cfg.FallbackServers), persisted, stateDir, cfg.AllowInsecureHTTP)
	planes.ignorePushed = !cfg.AcceptPushedFallbacks
	return planes
}

func newControlPlanes(primary string, configured, persisted []string, stateDir string, allowInsecure bool) *controlPlanes {
	c := &controlPlanes{primary: primary, active: primary, stateDir: stateDir, allowInsecure: allowInsecure, backoff: newReconnectBackoff()}
	c.configured = normalizeFallbackServers(configured, primary, allowInsecure)
	c.pushed = normalizeFallbackServers(persisted, primary, allowInsecure)
	return c
}

// servers is the rotation order: the primary, the configured fallbacks, then
// the pushed ones, each once.
func (c *controlPlanes) servers() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.serversLocked()
}

func (c *controlPlanes) serversLocked() []string {
	out := []string{c.primary}
	for _, s := range append(append([]string(nil), c.configured...), c.pushed...) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func (c *controlPlanes) current() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

func (c *controlPlanes) setActive(server string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active = server
	c.failures = 0
}

// afterCycle folds one work-loop cycle into the rotation and returns the
// server the next cycle uses and how long it should wait beyond the
// interval. cycleErr is the config fetch of the cycle: a reachable server
// (any answer below 500) keeps its place; a transport error or a 5xx moves
// to the next URL. Once every URL has failed in a row, each further failure
// adds a jittered backoff. On a fallback, the primary is asked again every
// primaryRecheckInterval and taken back as soon as it answers.
func (c *controlPlanes) afterCycle(cycleErr error, now time.Time, probe func(string) error) (string, time.Duration) {
	if controlPlaneAnswered(cycleErr) {
		c.mu.Lock()
		c.failures = 0
		onFallback, primary, active := c.active != c.primary, c.primary, c.active
		recheck := onFallback && probe != nil && now.Sub(c.lastPrimaryAt) >= primaryRecheckInterval
		if recheck {
			c.lastPrimaryAt = now
		}
		c.mu.Unlock()
		// The probe is a network call; it runs without the lock.
		if recheck && probe(primary) == nil {
			log.Printf("control plane: primary %s answers again; leaving fallback %s", primary, active)
			c.setActive(primary)
		}
		return c.current(), 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	all := c.serversLocked()
	c.failures++
	next := all[0]
	if i := slices.Index(all, c.active); i >= 0 {
		next = all[(i+1)%len(all)]
	}
	if next != c.active {
		log.Printf("control plane: %s failed (%v); trying %s next", c.active, boundedLoopError(cycleErr), next)
	}
	c.active = next
	if c.failures < len(all) {
		return c.active, 0
	}
	return c.active, c.backoff.delay(c.failures - len(all))
}

// controlPlaneAnswered reports whether err still proves the server is up: no
// error, or an HTTP answer below 500 (a refusal is the server's answer, not
// its absence, and another URL would not change it). A redirect is no answer:
// cpclient turns it into an error without a status.
func controlPlaneAnswered(err error) bool {
	if err == nil {
		return true
	}
	code, ok := agentHTTPStatusCode(err)
	return ok && code < http.StatusInternalServerError
}

// applyPushed takes the server's fallback list on a node that accepts it. An
// empty or absent list clears the stored one.
func (c *controlPlanes) applyPushed(remote []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pushedSeen && slices.Equal(remote, c.lastRemote) {
		return
	}
	c.pushedSeen = true
	if c.ignorePushed {
		c.lastRemote = slices.Clone(remote)
		if len(remote) > 0 {
			log.Printf("control plane: ignoring %d fallback URL(s) sent by the server; set %s=1 to accept them", len(remote), acceptPushedFallbacksEnv)
		}
		return
	}
	if len(remote) == 0 {
		c.clearPushedLocked()
		return
	}
	c.lastRemote = slices.Clone(remote)
	normalized := normalizeFallbackServers(remote, c.primary, c.allowInsecure)
	if len(normalized) == 0 || slices.Equal(normalized, c.pushed) {
		return
	}
	c.pushed = normalized
	log.Printf("control plane: server sent %d fallback URL(s): %s", len(normalized), strings.Join(normalized, ", "))
	if c.stateDir == "" {
		return
	}
	if err := saveFallbackServers(c.stateDir, normalized); err != nil {
		log.Printf("warning: fallback control-plane URLs not persisted: %v", err)
	}
}

// clearPushedLocked forgets the pushed list, in memory and on disk. An agent
// that was using one of its URLs goes back to the primary.
func (c *controlPlanes) clearPushedLocked() {
	if len(c.pushed) > 0 {
		log.Printf("control plane: the server sends no fallback URLs; forgetting %s", strings.Join(c.pushed, ", "))
	}
	c.pushed = nil
	c.lastRemote = nil
	if !slices.Contains(c.serversLocked(), c.active) {
		c.active = c.primary
		c.failures = 0
	}
	if c.stateDir == "" {
		return
	}
	if err := os.Remove(filepath.Join(c.stateDir, fallbackServersFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.pushedSeen = false // try again on the next config
		log.Printf("warning: stored fallback control-plane URLs not removed: %v", err)
	}
}

func isLoopbackControlPlane(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	h := u.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// normalizeFallbackServers trims, validates and dedupes fallback URLs,
// dropping the primary and anything checkServerTransport refuses (the node
// token travels to every one of them).
func normalizeFallbackServers(list []string, primary string, allowInsecure bool) []string {
	allowLoopback := isLoopbackControlPlane(primary)
	var out []string
	for _, raw := range list {
		u, err := normalizeControlPlaneURL(raw, allowInsecure, allowLoopback)
		if err != nil {
			if strings.TrimSpace(raw) != "" {
				log.Printf("warning: ignoring fallback control-plane URL: %v", err)
			}
			continue
		}
		if u == primary || slices.Contains(out, u) {
			continue
		}
		if len(out) == maxFallbackServers {
			log.Printf("warning: more than %d fallback control-plane URLs; ignoring the rest", maxFallbackServers)
			break
		}
		out = append(out, u)
	}
	return out
}

// normalizeControlPlaneURL accepts a bare http(s) origin URL, the way -server
// is given, and returns it without a trailing slash.
func normalizeControlPlaneURL(raw string, allowInsecure, allowLoopback bool) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not an absolute URL", raw)
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q must be a bare origin URL without path, credentials, query or fragment", raw)
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return "", fmt.Errorf("%q targets a link-local or unspecified address", raw)
		}
		if ip.IsLoopback() && !allowLoopback {
			return "", fmt.Errorf("%q targets loopback while primary is remote", raw)
		}
	} else if strings.EqualFold(host, "localhost") && !allowLoopback {
		return "", fmt.Errorf("%q targets localhost while primary is remote", raw)
	}
	if err := checkServerTransport(s, allowInsecure); err != nil {
		return "", err
	}
	return s, nil
}

func loadFallbackServers(stateDir string) ([]string, error) {
	if stateDir == "" {
		return nil, nil
	}
	raw, err := statefile.ReadBounded(filepath.Join(stateDir, fallbackServersFile), maxFallbackServersFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var doc fallbackServersDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", fallbackServersFile, err)
	}
	return doc.FallbackServers, nil
}

// setAsideFallbackServers renames the stored list so that no later start reads
// it, and reports whether there was one.
func setAsideFallbackServers(stateDir string) (bool, error) {
	if stateDir == "" {
		return false, nil
	}
	err := os.Rename(filepath.Join(stateDir, fallbackServersFile), filepath.Join(stateDir, fallbackServersIgnoredFile))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func saveFallbackServers(stateDir string, servers []string) error {
	data, err := json.MarshalIndent(fallbackServersDoc{FallbackServers: servers}, "", "  ")
	if err != nil {
		return err
	}
	return statefile.WriteAtomic(filepath.Join(stateDir, fallbackServersFile), append(data, '\n'), 0o600)
}

// helloWithFailover sends hello until one control plane takes it. Each round
// tries every URL once, in order, then waits a jittered backoff that grows
// per round. It replaces the old fatal exit, which left a node that booted
// during an outage with no agent at all until systemd's restart loop gave
// up. sleep returns false when the agent should stop waiting.
func helloWithFailover(cfg *agentConfig, planes *controlPlanes, health *loopHealth, hello func(agentConfig) error, sleep func(time.Duration) bool) bool {
	for round := 0; ; round++ {
		for _, server := range planes.servers() {
			cfg.Server = server
			err := health.run(stepHello, func() error { return hello(*cfg) })
			if err == nil {
				planes.setActive(server)
				if round > 0 || server != planes.primary {
					log.Printf("hello accepted by %s after %d failed round(s)", server, round)
				}
				return true
			}
			log.Printf("hello to %s failed: %v", server, err)
		}
		wait := planes.backoff.delay(round)
		health.waiting()
		if !sleep(wait) {
			return false
		}
	}
}
