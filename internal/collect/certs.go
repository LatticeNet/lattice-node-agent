package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

const (
	certCadence = 10 * time.Minute
	certTTL     = time.Hour
	// handshakeEvery is how old the answers of the listeners may get while
	// neither a lineage nor the set of listeners changed.
	handshakeEvery = 6 * time.Hour
	// passGap keeps a service that comes and goes from being asked on every
	// scan.
	passGap = 10 * time.Minute
	// passPoll is the cadence while a pass is open, so that its result
	// follows in the next batch.
	passPoll = time.Minute
)

// CertTarget names one TLS endpoint the operator wants watched, for a
// certificate that no manager on this host keeps.
type CertTarget struct {
	Address    string // "127.0.0.1:8443"
	ServerName string // sent as SNI
}

// CertCollector reports the certificates certbot, acme.sh and caddy keep on
// this host, whether something still renews each of them, and which local
// services serve them. It reads the public file of a lineage and the
// certificate files local servers name, and it asks local listeners for the
// certificate they present. It opens no key.
//
// The handshakes take up to 20 seconds, which the caller's cycle does not
// have. They run in one goroutine at a time that this collector owns; Collect
// reads files, returns at once, and reports what the last pass found.
type CertCollector struct {
	Roster  *Roster
	Targets []CertTarget
	// Root is put in front of every path. Tests only.
	Root string
	// Lifetime ends a pass when the agent stops. A pass also ends on its own
	// deadline.
	Lifetime context.Context
	// Wait makes Collect wait for the pass it started, for a caller that
	// prints one batch and exits.
	Wait bool

	handshake        handshakeFunc
	interfaceAddrs   func() ([]net.Addr, error)
	opened           func(path string) // tests see every file that is opened
	handshakeTimeout time.Duration
	passBudget       time.Duration

	mu      sync.Mutex
	pass    *consumerPass // the last pass that ended
	running chan struct{} // closed when the pass in flight ends
	fresh   bool          // a pass ended and no batch carries it yet
}

func (c *CertCollector) Name() string { return "certs" }

func (c *CertCollector) Cadence() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running != nil || c.fresh {
		return passPoll
	}
	return certCadence
}

func (c *CertCollector) TTL() time.Duration { return certTTL }

// certConsumers is the tls.consumers fact. Checked is true only when every
// local service that could serve the certificate was looked at.
type certConsumers struct {
	Checked bool   `json:"checked"`
	Reason  string `json:"reason,omitempty"`
}

func (c *CertCollector) Collect(ctx context.Context, nodeID string, at time.Time, cache *CommandCache) (model.FactBatch, error) {
	view, err := c.Roster.view(ctx, at, cache)
	if err != nil {
		return model.FactBatch{}, err
	}
	lineages, err := c.readLineages()
	if err != nil {
		return model.FactBatch{}, err
	}
	targets := slices.Clone(c.Targets)
	slices.SortFunc(targets, func(a, b CertTarget) int {
		return cmp.Or(cmp.Compare(a.Address, b.Address), cmp.Compare(a.ServerName, b.ServerName))
	})
	targets = slices.Compact(targets)
	targets = targets[:min(len(targets), maxLineages)]
	lineages = keepLineages(lineages, at, maxLineages-len(targets))
	c.schedules(ctx, cache, view, lineages)

	// Docker being unreadable costs the answer for every lineage, not the list.
	containers, containersErr := c.Roster.containers(ctx, cache, view)
	services := c.localServices(nodeID, view, containers)
	configs := map[*tlsProgram]programConfig{}
	plan := passPlan{targets: targets}
	for _, s := range services {
		if _, read := configs[s.program]; s.program != nil && !read {
			configs[s.program] = c.readConfig(s.program)
		}
		for _, l := range s.tcp {
			if !slices.Contains(plan.listeners, l) {
				plan.listeners = append(plan.listeners, l)
			}
		}
	}
	slices.SortFunc(plan.listeners, func(a, b netip.AddrPort) int {
		return cmp.Or(cmp.Compare(a.Port(), b.Port()), a.Addr().Compare(b.Addr()))
	})
	skipped := map[netip.AddrPort]bool{}
	for _, l := range plan.listeners[min(len(plan.listeners), maxListeners):] {
		skipped[l] = true
	}
	plan.listeners = plan.listeners[:min(len(plan.listeners), maxListeners)]

	known := map[string]bool{} // the certificate files of this host
	key := sha256.New()
	for _, l := range lineages {
		if l.leaf == nil {
			continue
		}
		known[l.leaf.SHA256] = true
		fmt.Fprintf(key, "lineage %s %s %s\n", l.manager, l.name, l.leaf.SHA256)
		for _, n := range l.leaf.probeNames() {
			if !slices.Contains(plan.names, n) {
				plan.names = append(plan.names, n)
			}
		}
	}
	if len(plan.names) == 0 {
		plan.listeners = nil // no certificate to look for
	}
	for _, l := range plan.listeners {
		fmt.Fprintf(key, "listener %s\n", l)
	}
	for _, t := range targets {
		fmt.Fprintf(key, "target %s %s\n", t.Address, t.ServerName)
	}
	plan.key = hex.EncodeToString(key.Sum(nil))
	var pass *consumerPass
	if len(plan.listeners)+len(plan.targets) > 0 {
		pass = c.look(ctx, plan, at)
	}

	b := certBatch{out: model.FactBatch{
		NodeID: nodeID, Collector: c.Name(), Schema: model.GraphSchemaV1,
		ObservedAt: at.UTC(), TTLSec: int(certTTL.Seconds()),
	}}
	for _, l := range lineages {
		if l.leaf == nil {
			b.add(nodeID, l, l.name, certConsumers{Reason: "certificate_unreadable"}, nil)
			continue
		}
		found, reason := findConsumers(l.leaf, known, services, skipped, configs, pass)
		switch {
		case reason == "" && containersErr != nil:
			reason = "containers_unknown"
		// Without its links a certificate would read as served by nobody.
		case len(b.out.Edges)+len(found) > maxLinks:
			found, reason = nil, "limit"
		}
		b.add(nodeID, l, l.name, certConsumers{Checked: reason == "", Reason: reason}, found)
	}
	for _, t := range targets {
		// The address of an endpoint stays on the node, like every other
		// address. Without a name to ask for, a digest of it tells two
		// endpoints apart.
		l := lineage{manager: "target", name: t.ServerName, renewal: certRenewal{Manager: "target"}}
		if l.name == "" {
			sum := sha256.Sum256([]byte(t.Address))
			l.name = "endpoint-" + hex.EncodeToString(sum[:5])
		}
		// A target is watched because the operator named it. Nobody looked
		// for what else serves its certificate.
		reason := "target"
		if pass == nil {
			reason = "pending"
		} else if leaf, asked := pass.targets[t]; !asked {
			reason = "pending"
		} else if l.leaf = leaf; leaf == nil {
			reason = "no_answer"
		} else if known[leaf.SHA256] {
			continue // a lineage of this host, reported above
		}
		b.add(nodeID, l, l.name, certConsumers{Reason: reason}, nil)
	}
	return b.batch()
}

// look returns the last pass that ended, and starts one when the answers are
// old or were given for other lineages, listeners or targets.
func (c *CertCollector) look(ctx context.Context, plan passPlan, at time.Time) *consumerPass {
	c.mu.Lock()
	due := c.pass == nil
	if !due {
		age := at.Sub(c.pass.at) // negative after the clock was set back
		due = age < 0 || age >= handshakeEvery || (c.pass.key != plan.key && age >= passGap)
	}
	if due && c.running == nil {
		done := make(chan struct{})
		c.running = done
		lifetime, budget := c.Lifetime, c.passBudget
		if lifetime == nil {
			lifetime = context.Background()
		}
		if budget <= 0 {
			budget = passBudget
		}
		// Not the caller's context: that one ends with the cycle, long before
		// the pass.
		go func() { // #nosec G118 -- bounded by its own deadline and by the agent's lifetime
			passCtx, cancel := context.WithTimeout(lifetime, budget)
			result := c.runPass(passCtx, plan, at)
			cancel()
			c.mu.Lock()
			c.pass, c.running, c.fresh = result, nil, true
			c.mu.Unlock()
			close(done)
		}()
	}
	running := c.running
	c.mu.Unlock()

	if c.Wait && running != nil {
		select {
		case <-running:
		case <-ctx.Done():
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running == nil {
		c.fresh = false
	}
	return c.pass
}

// schedules fills in whether something renews each lineage.
func (c *CertCollector) schedules(ctx context.Context, cache *CommandCache, view *hostView, lineages []lineage) {
	byManager := map[string]*bool{}
	for i, l := range lineages {
		scheduled, asked := byManager[l.manager]
		if !asked {
			switch l.manager {
			case "certbot":
				scheduled = either(c.certbotTimer(ctx, cache), c.crontabMentions(slices.Concat(rootCrontabs, systemCrontabs), "certbot"))
			case "acme.sh":
				scheduled = c.crontabMentions(rootCrontabs, "acme.sh", "--cron")
			case "caddy":
				running := view.runs("caddy")
				scheduled = &running
			}
			byManager[l.manager] = scheduled
		}
		lineages[i].renewal.Scheduled = scheduled
	}
}

// certbotTimer reports whether one of certbot's timers is active, or nil when
// systemd does not say.
func (c *CertCollector) certbotTimer(ctx context.Context, cache *CommandCache) *bool {
	out, err := cache.Run(ctx, "systemctl", append([]string{"show", "--no-pager", "-p", "ActiveState", "--"}, certbotTimers...)...)
	if err != nil {
		return nil
	}
	active := slices.Contains(strings.Fields(string(out)), "ActiveState=active")
	return &active
}

// either is true when one way of scheduling is known to be there, false when
// both are known to be missing, and nil otherwise.
func either(a, b *bool) *bool {
	yes := true
	switch {
	case (a != nil && *a) || (b != nil && *b):
		return &yes
	case a == nil || b == nil:
		return nil
	}
	return a
}

// certBatch gathers the lineages of one scan.
type certBatch struct {
	out  model.FactBatch
	seen map[string]bool
	err  error
}

func (b *certBatch) add(nodeID string, l lineage, name string, consumers certConsumers, served []consumer) {
	id := l.id(nodeID)
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	if b.seen[id] {
		return
	}
	b.seen[id] = true
	labels := map[string]string{"manager": l.manager}
	type fact struct {
		key   string
		value any
	}
	facts := []fact{{"tls.renewal", l.renewal}, {"tls.consumers", consumers}}
	if l.leaf != nil {
		if l.leaf.IssuerCN != "" {
			labels["issuer"] = l.leaf.IssuerCN
		}
		facts = append(facts, fact{"tls.cert", l.leaf})
	}
	b.out.Entities = append(b.out.Entities, model.GraphEntity{
		ID: id, Kind: "cert", Name: truncateString(strings.ToValidUTF8(name, "_"), 192), Labels: labels,
	})
	for _, f := range facts {
		raw, err := json.Marshal(f.value)
		if err != nil && b.err == nil {
			b.err = fmt.Errorf("encode %s of %s: %w", f.key, id, err)
		}
		b.out.Facts = append(b.out.Facts, model.GraphFact{Entity: id, Key: f.key, Value: raw, TTLSec: b.out.TTLSec})
	}
	for _, s := range served {
		b.out.Edges = append(b.out.Edges, model.GraphEdge{From: s.service, To: id, Rel: "secured_by", Attrs: s.attrs()})
	}
}

func (b *certBatch) batch() (model.FactBatch, error) {
	if b.err != nil {
		return model.FactBatch{}, b.err
	}
	// One service may serve one certificate on several ports; the server
	// tells such links apart by their number.
	slices.SortStableFunc(b.out.Edges, func(x, y model.GraphEdge) int {
		return cmp.Or(cmp.Compare(x.From, y.From), cmp.Compare(x.To, y.To), cmp.Compare(x.Attrs["port"], y.Attrs["port"]))
	})
	for i := range b.out.Edges {
		b.out.Edges[i].Seq = i + 1
	}
	return b.out, nil
}

// ParseCertTargets parses a comma-separated list of "host:port" or
// "host:port@sni" entries, for example "127.0.0.1:8443@notes.example.net".
func ParseCertTargets(raw string) []CertTarget {
	var out []CertTarget
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		addr, sni, _ := strings.Cut(item, "@")
		addr = strings.TrimSpace(addr)
		sni = strings.TrimSpace(sni)
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil || host == "" {
			continue
		}
		if p, perr := strconv.Atoi(portStr); perr != nil || p <= 0 || p > 65535 {
			continue
		}
		out = append(out, CertTarget{Address: addr, ServerName: sni})
	}
	return out
}
