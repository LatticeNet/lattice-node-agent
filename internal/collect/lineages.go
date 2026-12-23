package collect

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Where each manager keeps what it issued. Only the public file of a lineage
// is read; the key next to it is never opened.
const (
	certbotLiveDir    = "/etc/letsencrypt/live"
	certbotRenewalDir = "/etc/letsencrypt/renewal"
	acmeHomeDir       = "/root/.acme.sh"
	caddyStoreDir     = "/var/lib/caddy/.local/share/caddy/certificates"

	// maxCertFileBytes holds a leaf with a long chain behind it many times over.
	maxCertFileBytes = 256 << 10
	// maxLineages is below the server's 512 entities per batch.
	maxLineages = 500
	// maxCertNameBytes bounds dns_names of one certificate, so that 500
	// lineages stay below the 2 MiB the server accepts.
	maxCertNameBytes = 2 << 10
)

var (
	rootCrontabs   = []string{"/var/spool/cron/crontabs/root", "/var/spool/cron/root"}
	systemCrontabs = []string{"/etc/crontab"}
	// certbotTimers are the names of the package, the snap and the pip guide.
	certbotTimers = []string{"certbot.timer", "snap.certbot.renew.timer", "certbot-renew.timer"}
	// authenticatorRe is what a plugin name looks like. Anything else in that
	// place stays on the node.
	authenticatorRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	sniNameRe       = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// certLeaf is what a certificate says about itself, from a public file or
// from the wire.
type certLeaf struct {
	SubjectCN string    `json:"subject_cn,omitempty"`
	IssuerCN  string    `json:"issuer_cn,omitempty"`
	DNSNames  []string  `json:"dns_names"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	SHA256    string    `json:"sha256"`
	Truncated bool      `json:"truncated,omitempty"` // dns_names is cut

	names string // every name, for comparing two certificates
}

func newCertLeaf(c *x509.Certificate) *certLeaf {
	sum := sha256.Sum256(c.Raw)
	l := &certLeaf{
		SubjectCN: truncateString(strings.ToValidUTF8(c.Subject.CommonName, "_"), 256),
		IssuerCN:  truncateString(strings.ToValidUTF8(c.Issuer.CommonName, "_"), 256),
		DNSNames:  []string{},
		NotBefore: c.NotBefore.UTC(),
		NotAfter:  c.NotAfter.UTC(),
		SHA256:    hex.EncodeToString(sum[:]),
	}
	all := make([]string, 0, len(c.DNSNames))
	for _, n := range c.DNSNames {
		all = append(all, strings.ToLower(strings.ToValidUTF8(n, "_")))
	}
	if len(all) == 0 && c.Subject.CommonName != "" {
		all = append(all, strings.ToLower(l.SubjectCN))
	}
	slices.Sort(all)
	all = slices.Compact(all)
	l.names = strings.Join(all, "\n")
	size := 0
	for _, n := range all {
		if size += len(n) + 3; size > maxCertNameBytes {
			l.Truncated = true
			break
		}
		l.DNSNames = append(l.DNSNames, n)
	}
	return l
}

// version says whether other is this certificate (current) or an earlier
// issue of it. A certificate is often copied out of its manager's directory
// and served from the copy, so the file's place says nothing: the fingerprint
// does, and for an older copy the names do.
func (l *certLeaf) version(other *certLeaf, known map[string]bool) (is, current bool) {
	switch {
	case other.SHA256 == l.SHA256:
		return true, true
	case known[other.SHA256]: // the file of another lineage with the same names
		return false, false
	}
	return other.names == l.names && !other.NotBefore.After(l.NotBefore), false
}

// probeNames picks the names to ask a listener for. A wildcard cannot be
// asked for, so a name under it stands in.
func (l *certLeaf) probeNames() []string {
	var plain, wild []string
	for _, n := range strings.Split(l.names, "\n") {
		if base, ok := strings.CutPrefix(n, "*."); ok {
			n = "lattice-probe." + base
			if sniNameRe.MatchString(n) {
				wild = append(wild, n)
			}
		} else if sniNameRe.MatchString(n) {
			plain = append(plain, n)
		}
	}
	if cn := strings.ToLower(l.SubjectCN); slices.Contains(plain, cn) {
		plain = slices.Insert(slices.DeleteFunc(plain, func(n string) bool { return n == cn }), 0, cn)
	}
	names := append(plain, wild...)
	return names[:min(len(names), maxNamesPerLineage)]
}

// lineage is one certificate a manager keeps renewing under one name.
type lineage struct {
	manager string // certbot, acme.sh, caddy or target
	name    string
	leaf    *certLeaf // nil when the public file is not a certificate
	renewal certRenewal
}

type certRenewal struct {
	Manager       string `json:"manager"`
	Authenticator string `json:"authenticator,omitempty"`
	Scheduled     *bool  `json:"scheduled,omitempty"` // absent when it cannot be told
}

func (l lineage) id(nodeID string) string {
	return entityID("cert:"+nodeID+"/lineage/"+l.manager, l.name)
}

// open is the one place where this collector opens a file. A name that looks
// like a private key is refused whatever asked for it.
func (c *CertCollector) open(path string) (*os.File, error) {
	base := strings.ToLower(filepath.Base(path))
	if strings.HasSuffix(base, ".key") || strings.Contains(base, "privkey") || strings.Contains(base, "private") {
		return nil, fmt.Errorf("open %s: looks like a private key", path)
	}
	if c.opened != nil {
		c.opened(path)
	}
	return os.Open(filepath.Join(c.Root, path)) // #nosec G304 -- fixed public files of certificate managers, and certificate files a local server names
}

func (c *CertCollector) readDir(path string) ([]fs.DirEntry, error) {
	return os.ReadDir(filepath.Join(c.Root, path))
}

// readLeaf reads the first certificate of a PEM file, which is the leaf in
// every layout the managers and servers use.
func (c *CertCollector) readLeaf(path string) (*certLeaf, error) {
	f, err := c.open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxCertFileBytes))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			return nil, fmt.Errorf("read %s: no certificate in it", path)
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		return newCertLeaf(cert), nil
	}
}

// setting returns the first value of key in a "key = value" file, without its
// quotes. The files it reads hold account ids and paths, so only the one value
// asked for leaves this function.
func (c *CertCollector) setting(path, key string) string {
	f, err := c.open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		k, v, ok := strings.Cut(lines.Text(), "=")
		if ok && strings.TrimSpace(k) == key {
			return strings.Trim(strings.TrimSpace(v), `'"`)
		}
	}
	return ""
}

// subdirs lists the directories of a store. A store that is not there holds
// nothing; one that cannot be read is a failure, because the node may keep
// certificates in it.
func (c *CertCollector) subdirs(path string) ([]string, error) {
	entries, err := c.readDir(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read certificate store %s: %w", path, err)
	}
	var out []string
	for _, e := range entries {
		// certbot's live entries may be links to directories.
		if e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// readLineages lists what certbot, acme.sh and caddy keep on this host.
func (c *CertCollector) readLineages() ([]lineage, error) {
	var out []lineage
	add := func(manager, name, certPath, authenticator string) {
		l := lineage{manager: manager, name: strings.ToValidUTF8(name, "_"), renewal: certRenewal{Manager: manager}}
		if authenticatorRe.MatchString(authenticator) {
			l.renewal.Authenticator = authenticator
		}
		// A file that is no certificate is still a lineage, one that needs a look.
		l.leaf, _ = c.readLeaf(certPath)
		out = append(out, l)
	}

	names, err := c.subdirs(certbotLiveDir)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		add("certbot", name, filepath.Join(certbotLiveDir, name, "cert.pem"),
			c.setting(filepath.Join(certbotRenewalDir, name+".conf"), "authenticator"))
	}

	if names, err = c.subdirs(acmeHomeDir); err != nil {
		return nil, err
	}
	for _, name := range names {
		domain := strings.TrimSuffix(name, "_ecc")
		certPath := filepath.Join(acmeHomeDir, name, domain+".cer")
		// acme.sh keeps its CA accounts, hooks and unfinished orders next to
		// the lineages.
		if _, err := os.Stat(filepath.Join(c.Root, certPath)); err != nil {
			continue
		}
		add("acme.sh", name, certPath, acmeAuthenticator(c.setting(filepath.Join(acmeHomeDir, name, domain+".conf"), "Le_Webroot")))
	}

	issuers, err := c.subdirs(caddyStoreDir)
	if err != nil {
		return nil, err
	}
	caddy := map[string]int{}
	for _, issuer := range issuers {
		if names, err = c.subdirs(filepath.Join(caddyStoreDir, issuer)); err != nil {
			return nil, err
		}
		for _, name := range names {
			certPath := filepath.Join(caddyStoreDir, issuer, name, name+".crt")
			if _, err := os.Stat(filepath.Join(c.Root, certPath)); err != nil {
				continue
			}
			add("caddy", name, certPath, "")
			// caddy asks a second CA when the first fails, and then holds the
			// name twice. It serves the later one.
			added := len(out) - 1
			if first, dup := caddy[name]; !dup {
				caddy[name] = added
			} else {
				if a, b := out[first].leaf, out[added].leaf; a == nil || (b != nil && b.NotBefore.After(a.NotBefore)) {
					out[first] = out[added]
				}
				out = out[:added]
			}
		}
	}
	return out, nil
}

// acmeAuthenticator reads acme.sh's Le_Webroot: a DNS hook, a mode, or the
// directory of a webroot, which stays on the node.
func acmeAuthenticator(webroot string) string {
	first, _, _ := strings.Cut(webroot, ",")
	switch {
	case first == "no":
		return "standalone"
	case strings.HasPrefix(first, "/"):
		return "webroot"
	}
	return first
}

// crontabMentions reports whether a line of one of the crontabs runs what the
// needles name. It is nil when a crontab exists and cannot be read.
func (c *CertCollector) crontabMentions(paths []string, needles ...string) *bool {
	found, unknown := false, false
	for _, path := range paths {
		f, err := c.open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			unknown = true
			continue
		}
		lines := bufio.NewScanner(f)
	scan:
		for lines.Scan() {
			line := strings.TrimSpace(lines.Text())
			if strings.HasPrefix(line, "#") {
				continue
			}
			for _, n := range needles {
				if !strings.Contains(line, n) {
					continue scan
				}
			}
			found = true
		}
		_ = f.Close()
	}
	if !found && unknown {
		return nil
	}
	return &found
}

// keepLineages cuts the list to what one batch may carry. Certificates that
// are still valid go first, the next to expire before the others.
func keepLineages(all []lineage, at time.Time, limit int) []lineage {
	rank := func(l lineage) (int, time.Duration) {
		switch {
		case l.leaf == nil:
			return 1, 0
		case l.leaf.NotAfter.Before(at):
			return 2, at.Sub(l.leaf.NotAfter)
		}
		return 0, l.leaf.NotAfter.Sub(at)
	}
	slices.SortStableFunc(all, func(a, b lineage) int {
		ra, da := rank(a)
		rb, db := rank(b)
		return cmp.Or(cmp.Compare(ra, rb), cmp.Compare(da, db), cmp.Compare(a.manager, b.manager), cmp.Compare(a.name, b.name))
	})
	return all[:min(len(all), limit)]
}
