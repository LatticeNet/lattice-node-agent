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
	// neither a lineage nor a listener changed.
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
// this host, whether something still renews each of them, and the local
// services it saw using them. It reads the one public file of each lineage
// and asks local listeners for the certificate they present. It opens no key.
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

func (c *CertCollector) Collect(ctx context.Context, nodeID string, at time.Time, cache *CommandCache) (model.FactBatch, error) {
	view, err := c.Roster.view(ctx, at, cache)
	if err != nil {
		return model.FactBatch{}, err
	}
	files := newHostFiles(ctx, c.Root, c.opened)
	lineages, err := readLineages(files)
	if err != nil {
		return model.FactBatch{}, err
	}
	targets := slices.Clone(c.Targets)
	slices.SortFunc(targets, func(a, b CertTarget) int {
		return cmp.Or(cmp.Compare(a.Address, b.Address), cmp.Compare(a.ServerName, b.ServerName))
	})
	targets = slices.Compact(targets)
	targets = targets[:min(len(targets), maxLineages)]
	lineages = keepLineages(lineages, at, maxLineages)
	out := model.FactBatch{
		NodeID: nodeID, Collector: c.Name(), Schema: model.GraphSchemaV1,
		ObservedAt: at.UTC(), TTLSec: int(certTTL.Seconds()),
	}
	if len(lineages)+len(targets) == 0 {
		return out, nil
	}
	c.schedules(ctx, cache, files, view, lineages)

	// Without Docker's list the links of containers are missing, which says
	// nothing about the certificates.
	containers, _ := c.Roster.containers(ctx, cache, view)
	listeners := c.listeners(nodeID, view, containers)

	// The plan: the operator's targets first, then the names of the lineages
	// in turn, the most urgent first, for every listener.
	plan := passPlan{asks: map[string][]string{}, owners: map[string]string{}, files: map[string]bool{}}
	key := sha256.New()
	for _, t := range targets {
		plan.ask(targetAddress(t), t.ServerName)
		fmt.Fprintf(key, "target %s %s\n", t.Address, t.ServerName)
	}
	var names [][]string
	for _, l := range lineages {
		if l.leaf != nil {
			names = append(names, l.leaf.askNames())
			plan.files[l.leaf.SHA256] = true
			fmt.Fprintf(key, "lineage %s %s %s\n", l.manager, l.name, l.leaf.SHA256)
		}
	}
	for round := 0; round < maxAsks && len(names) > 0; round++ {
		for _, of := range names {
			for _, at := range listeners {
				if round < len(of) {
					plan.ask(at.at.String(), of[round])
				}
			}
		}
	}
	for _, l := range listeners {
		plan.owners[l.at.String()] = l.service
		fmt.Fprintf(key, "listener %s %s %d\n", l.at, l.service, l.pid)
	}
	plan.key = hex.EncodeToString(key.Sum(nil))
	var pass *consumerPass
	if len(plan.asks) > 0 {
		pass = c.look(ctx, plan, at)
	}

	// The targets come first and the lineages fill what is left of the list.
	// A target that presents a lineage in the list is that lineage and takes
	// no place, which leaves room for one more lineage, which another target
	// may present. So a list that was cut is always full.
	kept := min(len(lineages), maxLineages-len(targets))
	var others []lineage
	for {
		others = targetLineages(targets, pass, lineages[:kept])
		room := min(len(lineages), maxLineages-len(others))
		if room <= kept {
			break
		}
		kept = room
	}
	lineages = lineages[:kept]

	seen := map[string]bool{}
	add := func(l lineage) string {
		id := l.id(nodeID)
		if seen[id] {
			return id
		}
		seen[id] = true
		labels := map[string]string{"manager": l.manager}
		values, keys := []any{l.renewal}, []string{"tls.renewal", "tls.cert"}
		if l.leaf != nil {
			values = append(values, l.leaf)
			if l.leaf.IssuerCN != "" {
				labels["issuer"] = l.leaf.IssuerCN
			}
		}
		out.Entities = append(out.Entities, model.GraphEntity{ID: id, Kind: "cert", Name: fitJSON(cmp.Or(l.shown, l.name), 192), Labels: labels})
		for i, v := range values {
			raw, merr := json.Marshal(v)
			err = cmp.Or(err, merr)
			out.Facts = append(out.Facts, model.GraphFact{Entity: id, Key: keys[i], Value: raw, TTLSec: out.TTLSec})
		}
		return id
	}
	ids := make([]string, len(lineages))
	for i, l := range lineages {
		ids[i] = add(l)
	}
	for _, l := range others {
		add(l)
	}
	if err != nil {
		return model.FactBatch{}, fmt.Errorf("encode the certificates: %w", err)
	}

	served := mergeConsumers(handshakeConsumers(pass, listeners, lineages))
	for i, s := range served[:min(len(served), maxLinks)] {
		// One service may serve one certificate on several ports; the server
		// tells such links apart by their number.
		attrs := s.attrs()
		attrs["at"] = pass.at.UTC().Format(time.RFC3339)
		attrs["within_s"] = strconv.Itoa(pass.withinSec)
		out.Edges = append(out.Edges, model.GraphEdge{From: s.service, To: ids[s.lineage], Rel: "secured_by", Seq: i + 1, Attrs: attrs})
	}
	return out, nil
}

// targetLineages lists the targets as certificates of their own, without
// those that present the file of one of the lineages.
func targetLineages(targets []CertTarget, pass *consumerPass, lineages []lineage) []lineage {
	files := map[string]bool{}
	for _, l := range lineages {
		if l.leaf != nil {
			files[l.leaf.SHA256] = true
		}
	}
	var out []lineage
	for _, t := range targets {
		// The address of an endpoint stays on the node, like every other
		// address. A digest of it tells two endpoints with one name apart.
		sum := sha256.Sum256([]byte(t.Address))
		name := cmp.Or(t.ServerName, "endpoint") + "-" + hex.EncodeToString(sum[:5])
		l := lineage{manager: "target", name: name, shown: cmp.Or(t.ServerName, name), renewal: certRenewal{Manager: "target"}}
		if pass != nil {
			l.leaf = pass.leaves[targetAddress(t)][t.ServerName]
		}
		if l.leaf == nil || !files[l.leaf.SHA256] {
			out = append(out, l)
		}
	}
	return out
}

// targetAddress writes a target's address the way a listener's is written,
// so that a target at a listener shares its allowance of handshakes. An IPv4
// address written as an IPv6 one is the same address.
func targetAddress(t CertTarget) string {
	if at, err := netip.ParseAddrPort(t.Address); err == nil {
		return netip.AddrPortFrom(at.Addr().Unmap(), at.Port()).String()
	}
	return t.Address
}

// look returns the last pass that ended, and starts one when the answers are
// old or were given for other lineages, listeners or targets. What a listener
// presented is reported until the next pass ends and no longer: a pass
// replaces the one before it whole.
func (c *CertCollector) look(ctx context.Context, plan passPlan, at time.Time) *consumerPass {
	c.mu.Lock()
	due := c.pass == nil
	if !due {
		age := at.Sub(c.pass.started) // negative after the clock was set back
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
func (c *CertCollector) schedules(ctx context.Context, cache *CommandCache, files *hostFiles, view *hostView, lineages []lineage) {
	byManager := map[string]*bool{}
	no := false
	for i, l := range lineages {
		scheduled, asked := byManager[l.manager]
		if !asked {
			switch l.manager {
			case "certbot":
				scheduled = either(c.certbotTimer(ctx, cache), files.crontabMentions(slices.Concat(rootCrontabs, systemCrontabs), "certbot"))
			case "acme.sh":
				scheduled = files.crontabMentions(rootCrontabs, "acme.sh", "--cron")
			case "caddy":
				running := view.runs("caddy")
				scheduled = &running
			}
			byManager[l.manager] = scheduled
		}
		if l.orphan {
			scheduled = &no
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
