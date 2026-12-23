package collect

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Where each manager keeps what it issued. Of a store only the one public
// file each lineage has is opened, under the exact name its manager gives it.
const (
	certbotLiveDir    = "/etc/letsencrypt/live"
	certbotRenewalDir = "/etc/letsencrypt/renewal"
	acmeHomeDir       = "/root/.acme.sh"
	caddyStoreDir     = "/var/lib/caddy/.local/share/caddy/certificates"

	// maxCertFileBytes holds a leaf with a long chain behind it several times.
	maxCertFileBytes = 64 << 10
	maxCrontabBytes  = 64 << 10
	// maxLineages is how many certificates one node reports. The server
	// reads a list of this length as cut.
	maxLineages = 100
	// maxCertNameBytes bounds dns_names of one certificate as JSON writes it.
	maxCertNameBytes = 2 << 10
)

var (
	rootCrontabs   = []string{"/var/spool/cron/crontabs/root", "/var/spool/cron/root"}
	systemCrontabs = []string{"/etc/crontab"}
	// certbotTimers are the names of the package, the snap and the pip guide.
	certbotTimers  = []string{"certbot.timer", "snap.certbot.renew.timer", "certbot-renew.timer"}
	certbotIssueRe = regexp.MustCompile(`^cert[0-9]+\.pem$`)
	sniNameRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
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

	names      []string // every name, sorted, for comparing two certificates
	issuer     string   // who signed it, for telling an earlier issue from a stranger
	selfSigned bool     // it names itself as its issuer
}

// newCertLeaf returns nil for a certificate with a date outside the years
// JSON can write, which a certificate may carry and no fact can.
func newCertLeaf(c *x509.Certificate) *certLeaf {
	for _, date := range []time.Time{c.NotBefore.UTC(), c.NotAfter.UTC()} {
		if date.Year() < 0 || date.Year() > 9999 {
			return nil
		}
	}
	sum := sha256.Sum256(c.Raw)
	l := &certLeaf{
		SubjectCN: fitJSON(strings.ToValidUTF8(c.Subject.CommonName, "_"), 256),
		IssuerCN:  fitJSON(strings.ToValidUTF8(c.Issuer.CommonName, "_"), 256),
		DNSNames:  []string{},
		NotBefore: c.NotBefore.UTC(),
		NotAfter:  c.NotAfter.UTC(),
		SHA256:    hex.EncodeToString(sum[:]),
		// A CA signs with several intermediates in turn, so the organisation
		// is the issuer where there is one.
		issuer:     cmp.Or(strings.Join(c.Issuer.Organization, "\n"), c.Issuer.String()),
		selfSigned: bytes.Equal(c.RawSubject, c.RawIssuer),
	}
	for _, n := range c.DNSNames {
		l.names = append(l.names, strings.ToLower(strings.ToValidUTF8(n, "_")))
	}
	if len(l.names) == 0 && c.Subject.CommonName != "" {
		l.names = append(l.names, strings.ToLower(l.SubjectCN))
	}
	slices.Sort(l.names)
	l.names = slices.Compact(l.names)
	size := 0
	for _, n := range l.names {
		raw, _ := json.Marshal(n)
		if size += len(raw) + 1; size > maxCertNameBytes {
			l.Truncated = true
			break
		}
		l.DNSNames = append(l.DNSNames, n)
	}
	return l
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

// version says whether other, a certificate some service presents, is this
// lineage's file (current) or may be an earlier issue of it: from the same
// issuer, for one of its names, and older than the file. Anything else that
// carries the name is not this lineage's: a certificate of another CA, one
// that is self-signed whatever issuer it names, and the file of another
// lineage.
func (l *certLeaf) version(other *certLeaf, files map[string]bool) (is, current bool) {
	switch {
	case other.SHA256 == l.SHA256:
		return true, true
	case files[other.SHA256] || other.selfSigned || other.issuer != l.issuer || !other.NotBefore.Before(l.NotBefore):
		return false, false
	}
	return slices.ContainsFunc(l.names, func(n string) bool {
		_, shared := slices.BinarySearch(other.names, n)
		return shared
	}), false
}

// askNames lists the names a listener can be asked for. A name under a
// wildcard stands in for it.
func (l *certLeaf) askNames() []string {
	var names []string
	for _, n := range l.names {
		if base, wild := strings.CutPrefix(n, "*."); wild {
			n = "lattice-probe." + base
		}
		if sniNameRe.MatchString(n) {
			names = append(names, n)
		}
	}
	return names
}

// lineage is one certificate a manager keeps renewing under one name.
type lineage struct {
	manager string // certbot, acme.sh, caddy or target
	name    string
	shown   string    // what a target is called where its name carries a digest
	leaf    *certLeaf // nil when the public file could not be read as a certificate
	renewal certRenewal
	// orphan is a certbot lineage without its renewal file: certbot does not
	// renew it, whatever its timer does.
	orphan bool
}

type certRenewal struct {
	Manager   string `json:"manager"`
	Scheduled *bool  `json:"scheduled,omitempty"` // absent when it cannot be told
}

func (l lineage) id(nodeID string) string {
	return entityID("cert:"+nodeID+"/lineage/"+l.manager, l.name)
}

// leaf reads the certificate a PEM file starts with.
func (f *hostFiles) leaf(path string) (*certLeaf, error) {
	raw, err := f.read(path, maxCertFileBytes)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("read %s: does not start with a certificate: %w", path, errUnfit)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("read %s: %v: %w", path, err, errUnfit)
	}
	leaf := newCertLeaf(cert)
	if leaf == nil {
		return nil, fmt.Errorf("read %s: a date no fact can carry: %w", path, errUnfit)
	}
	return leaf, nil
}

// subdirs lists the directories of a store. A store that is not there holds
// nothing; one that cannot be listed is a failure, because the node may keep
// certificates in it.
func (f *hostFiles) subdirs(path string) ([]string, error) {
	entries, err := f.names(path)
	if err != nil {
		return nil, fmt.Errorf("list certificate store %s: %w", path, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// readLineages lists what certbot, acme.sh and caddy keep on this host. A
// public file that cannot be read costs its lineage the certificate and the
// others nothing.
func readLineages(f *hostFiles) ([]lineage, error) {
	var out []lineage
	// add reads the public file of one lineage. It has to be where want
	// says once its links are followed: for certbot that is one of the
	// issues in the archive, for the others the file itself. A store keeps
	// other directories too; optional leaves one without the file out.
	add := func(l lineage, public, want string, issue *regexp.Regexp, optional bool) {
		resolved, err := f.resolve(public)
		switch {
		case errors.Is(err, fs.ErrNotExist) && optional:
			return
		case err != nil:
		case filepath.Dir(resolved) != want || (issue != nil && !issue.MatchString(filepath.Base(resolved))) || (issue == nil && resolved != public):
		default:
			l.leaf, _ = f.leaf(resolved)
		}
		l.name = strings.ToValidUTF8(l.name, "_")
		l.renewal.Manager = l.manager
		out = append(out, l)
	}

	names, err := f.subdirs(certbotLiveDir)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		archive := filepath.Join(filepath.Dir(certbotLiveDir), "archive", name)
		_, err := os.Lstat(filepath.Join(f.root, certbotRenewalDir, name+".conf"))
		add(lineage{manager: "certbot", name: name, orphan: errors.Is(err, fs.ErrNotExist)},
			filepath.Join(certbotLiveDir, name, "cert.pem"), archive, certbotIssueRe, false)
	}

	if names, err = f.subdirs(acmeHomeDir); err != nil {
		return nil, err
	}
	for _, name := range names {
		dir := filepath.Join(acmeHomeDir, name)
		add(lineage{manager: "acme.sh", name: name}, filepath.Join(dir, strings.TrimSuffix(name, "_ecc")+".cer"), dir, nil, true)
	}

	issuers, err := f.subdirs(caddyStoreDir)
	if err != nil {
		return nil, err
	}
	caddy := map[string]int{}
	for _, issuer := range issuers {
		if names, err = f.subdirs(filepath.Join(caddyStoreDir, issuer)); err != nil {
			return nil, err
		}
		for _, name := range names {
			dir, before := filepath.Join(caddyStoreDir, issuer, name), len(out)
			add(lineage{manager: "caddy", name: name}, filepath.Join(dir, name+".crt"), dir, nil, true)
			if len(out) == before {
				continue
			}
			// caddy asks a second CA when the first fails, and then holds the
			// name twice. It serves the later one.
			if first, dup := caddy[name]; !dup {
				caddy[name] = before
			} else {
				if a, b := out[first].leaf, out[before].leaf; a == nil || (b != nil && b.NotBefore.After(a.NotBefore)) {
					out[first] = out[before]
				}
				out = out[:before]
			}
		}
	}
	return out, f.ctx.Err()
}

// crontabMentions reports whether a line of one of the crontabs runs what the
// needles name. It is nil when a crontab exists and cannot be read.
func (f *hostFiles) crontabMentions(paths []string, needles ...string) *bool {
	found, unknown := false, false
	for _, path := range paths {
		file, err := f.open(path, maxCrontabBytes)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			unknown = true
			continue
		}
		lines := bufio.NewScanner(file)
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
		unknown = unknown || lines.Err() != nil
		_ = file.Close()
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
