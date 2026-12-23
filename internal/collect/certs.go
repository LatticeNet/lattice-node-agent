package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	// maxBatchBytes keeps the encoded batch under 1.5 MiB with room for its
	// envelope. The server refuses a request over 2 MiB whole.
	maxBatchBytes = 3<<19 - 16<<10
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
	Roster *Roster
	// Units is the collector whose list of units says what is enabled and
	// stopped. Without it no certificate reads as checked.
	Units   *UnitsCollector
	Targets []CertTarget
	// Root is put in front of every path. Tests only.
	Root string
	// Lifetime ends a pass when the agent stops. A pass also ends on its own
	// deadline.
	Lifetime context.Context
	// Wait makes Collect wait for the pass it started, for a caller that
	// prints one batch and exits.
	Wait bool
	// Explain, when set, is told which services are not accounted for and
	// why. That stays on the node; the batch carries one reason per lineage.
	Explain io.Writer

	handshake        handshakeFunc
	interfaceAddrs   func() ([]net.Addr, error)
	opened           func(path string) // tests see every file that is opened
	handshakeTimeout time.Duration
	passBudget       time.Duration

	udpSeen map[string]time.Time // when a service last held a UDP socket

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
// service of the host is accounted for; Reason says what was not.
type certConsumers struct {
	Checked bool   `json:"checked"`
	Reason  string `json:"reason,omitempty"`
}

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
	lineages = keepLineages(lineages, at, maxLineages-len(targets))
	if len(lineages)+len(targets) == 0 {
		return encodeCerts(nodeID, at, nil)
	}
	c.schedules(ctx, cache, files, view, lineages)

	// The lists every "nobody serves it" rests on. One that could not be
	// read leaves every lineage open.
	var units []unitStatus
	unitsErr := errors.New("no unit list")
	if c.Units != nil {
		if unitsErr = c.Units.refresh(ctx, at, cache, view); unitsErr == nil {
			units = c.Units.units
		}
	}
	containers, containersErr := c.Roster.containers(ctx, cache, view)
	services := c.localServices(nodeID, at, view, units, containers)

	configs := map[*tlsProgram][]*certLeaf{}
	plan := passPlan{targets: targets}
	for _, s := range services {
		if _, read := configs[s.program]; s.program != nil && !read {
			if configs[s.program], err = configLeaves(files, s.program); err != nil {
				return model.FactBatch{}, err
			}
		}
		plan.listeners = append(plan.listeners, s.listeners...)
	}
	slices.SortFunc(plan.listeners, func(a, b listener) int {
		return cmp.Or(cmp.Compare(a.at.Port(), b.at.Port()), a.at.Addr().Compare(b.at.Addr()), cmp.Compare(a.key, b.key))
	})
	skipped := map[string]bool{}
	asked := map[netip.AddrPort]bool{}
	plan.listeners = slices.DeleteFunc(plan.listeners, func(l listener) bool {
		if !asked[l.at] && len(asked) == maxListeners {
			skipped[l.key] = true
			return true
		}
		asked[l.at] = true
		return false
	})

	known := map[string]bool{} // the certificate files of this host
	key := sha256.New()
	for _, l := range lineages {
		if l.leaf == nil {
			continue
		}
		known[l.leaf.SHA256] = true
		fmt.Fprintf(key, "lineage %s %s %s\n", l.manager, l.name, l.leaf.SHA256)
		names, _ := l.leaf.askNames()
		for _, n := range names {
			if !slices.Contains(plan.names, n) {
				plan.names = append(plan.names, n)
			}
		}
	}
	if len(plan.names) == 0 {
		plan.listeners = nil // no certificate to look for
	}
	for _, l := range plan.listeners {
		fmt.Fprintf(key, "listener %s\n", l.key)
	}
	for _, t := range targets {
		fmt.Fprintf(key, "target %s %s\n", t.Address, t.ServerName)
	}
	plan.key = hex.EncodeToString(key.Sum(nil))
	var pass *consumerPass
	if len(plan.listeners)+len(plan.targets) > 0 {
		pass = c.look(ctx, plan, at)
	}

	var rows []certRow
	explain := map[string]bool{}
	for _, l := range lineages {
		if l.leaf == nil {
			rows = append(rows, certRow{lineage: l, name: l.name, consumers: certConsumers{Reason: "certificate_unreadable"}})
			continue
		}
		found, open := findConsumers(l.leaf, known, services, skipped, configs, pass)
		_, doubt := l.leaf.askNames()
		reasons := map[string]bool{doubt: true, "units_unknown": unitsErr != nil, "containers_unknown": containersErr != nil}
		for service, why := range open {
			reasons[why] = true
			explain[service+": not accounted for ("+why+")"] = true
		}
		if doubt != "" {
			explain[l.id(nodeID)+": cannot be shown to be unused ("+doubt+")"] = true
		}
		reason := ""
		if i := slices.IndexFunc(doubtOrder, func(r string) bool { return reasons[r] }); i >= 0 {
			reason = doubtOrder[i]
		}
		rows = append(rows, certRow{lineage: l, name: l.name, consumers: certConsumers{Checked: reason == "", Reason: reason}, served: found})
	}
	for _, t := range targets {
		// The address of an endpoint stays on the node, like every other
		// address. A digest of it tells two endpoints with one name apart.
		sum := sha256.Sum256([]byte(t.Address))
		name := cmp.Or(t.ServerName, "endpoint")
		l := lineage{manager: "target", name: name + "-" + hex.EncodeToString(sum[:5]), renewal: certRenewal{Manager: "target"}}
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
		rows = append(rows, certRow{lineage: l, name: cmp.Or(t.ServerName, l.name), consumers: certConsumers{Reason: reason}})
	}
	if c.Explain != nil {
		if unitsErr != nil {
			explain["the unit list could not be read: "+unitsErr.Error()] = true
		}
		if containersErr != nil {
			explain["the container list could not be read: "+containersErr.Error()] = true
		}
		lines := make([]string, 0, len(explain))
		for line := range explain {
			lines = append(lines, line)
		}
		slices.Sort(lines)
		for _, line := range lines {
			_, _ = fmt.Fprintln(c.Explain, "certs: "+line)
		}
	}
	return encodeCerts(nodeID, at, rows)
}

// look returns the last pass that ended, and starts one when the answers are
// old or were given for other lineages, listeners or targets. An answer of an
// older pass is found only under the key of the listener it was given by, so
// what is returned here is never read as the answer of another service.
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
func (c *CertCollector) schedules(ctx context.Context, cache *CommandCache, files *hostFiles, view *hostView, lineages []lineage) {
	byManager := map[string]*bool{}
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

// certRow is one lineage on its way into the batch.
type certRow struct {
	lineage   lineage
	name      string // shown to people; the id is built from the lineage
	consumers certConsumers
	served    []consumer
}

// encodeCerts builds the batch, the most urgent lineage first. Every lineage
// is listed, and every link goes with it, because a link only ever proves a
// use. When the bytes run out, the lineages that are left go without their
// facts: such a one reads as neither known nor checked, and nothing was
// dropped behind the server's back. The caps on names and ids are such that
// the lineages and links of the fullest list fit.
func encodeCerts(nodeID string, at time.Time, rows []certRow) (model.FactBatch, error) {
	out := model.FactBatch{
		NodeID: nodeID, Collector: "certs", Schema: model.GraphSchemaV1,
		ObservedAt: at.UTC(), TTLSec: int(certTTL.Seconds()),
	}
	var failed error
	size := 0
	// add counts what v takes in the batch and reports whether it fits.
	add := func(v any) bool {
		raw, err := json.Marshal(v)
		if err != nil {
			failed = cmp.Or(failed, fmt.Errorf("encode the certificates: %w", err))
		}
		if size+len(raw)+1 > maxBatchBytes {
			return false
		}
		size += len(raw) + 1
		return true
	}
	seen := map[string]bool{}
	rows = slices.DeleteFunc(slices.Clone(rows), func(r certRow) bool {
		id := r.lineage.id(nodeID)
		dup := seen[id]
		seen[id] = true
		return dup
	})

	for _, r := range rows {
		labels := map[string]string{"manager": r.lineage.manager}
		if r.lineage.leaf != nil && r.lineage.leaf.IssuerCN != "" {
			labels["issuer"] = fitJSON(r.lineage.leaf.IssuerCN, 256)
		}
		e := model.GraphEntity{ID: r.lineage.id(nodeID), Kind: "cert", Name: fitJSON(strings.ToValidUTF8(r.name, "_"), 192), Labels: labels}
		if add(e) {
			out.Entities = append(out.Entities, e)
		}
	}
	for i, r := range rows {
		fits := len(out.Edges)+len(r.served) <= maxLinks
		var edges []model.GraphEdge
		for _, s := range r.served {
			// The number that tells two links of one pair apart is given
			// below; its digits are counted here.
			e := model.GraphEdge{From: s.service, To: r.lineage.id(nodeID), Rel: "secured_by", Seq: maxLinks, Attrs: s.attrs()}
			fits = fits && add(e)
			edges = append(edges, e)
		}
		if fits {
			out.Edges = append(out.Edges, edges...)
		} else {
			// Without its links a certificate would read as served by nobody.
			rows[i].consumers = certConsumers{Reason: "limit"}
		}
	}
	for _, r := range rows {
		values := []any{r.lineage.renewal, r.consumers}
		keys := []string{"tls.renewal", "tls.consumers", "tls.cert"}
		if r.lineage.leaf != nil {
			values = append(values, r.lineage.leaf)
		}
		before := size
		var facts []model.GraphFact
		fits := true
		for i, v := range values {
			value, err := json.Marshal(v)
			if err != nil {
				failed = cmp.Or(failed, fmt.Errorf("encode the certificates: %w", err))
			}
			f := model.GraphFact{Entity: r.lineage.id(nodeID), Key: keys[i], Value: value, TTLSec: out.TTLSec}
			fits = fits && add(f)
			facts = append(facts, f)
		}
		if !fits {
			size = before
			break // and every lineage after it, which is less urgent
		}
		out.Facts = append(out.Facts, facts...)
	}
	if failed != nil {
		return model.FactBatch{}, failed
	}
	// One service may serve one certificate on several ports; the server
	// tells such links apart by their number.
	slices.SortStableFunc(out.Edges, func(x, y model.GraphEdge) int {
		return cmp.Or(cmp.Compare(x.From, y.From), cmp.Compare(x.To, y.To), cmp.Compare(x.Attrs["port"], y.Attrs["port"]))
	})
	for i := range out.Edges {
		out.Edges[i].Seq = i + 1
	}
	return out, nil
}

// fitJSON cuts s so that it takes at most limit bytes in JSON, where some
// characters are written six times as long.
func fitJSON(s string, limit int) string {
	s = truncateString(s, limit)
	for {
		raw, err := json.Marshal(s)
		if err != nil || len(raw) <= limit+2 {
			return s
		}
		s = truncateString(s, len(s)-(len(raw)-limit)/6-1)
	}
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
