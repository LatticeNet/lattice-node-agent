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
	"io/fs"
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

	// maxCertFileBytes holds a leaf with a long chain behind it several times.
	maxCertFileBytes = 64 << 10
	maxSettingBytes  = 64 << 10
	// maxLineages is below the server's 512 entities per batch. The server
	// reads a list of this length as cut.
	maxLineages = 500
	// maxCertNameBytes bounds dns_names of one certificate.
	maxCertNameBytes = 2 << 10
	// maxLineageNames is how many names of one lineage a listener is asked
	// for. A lineage with more cannot be shown to be unused.
	maxLineageNames = 8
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

	names []string // every name, sorted, for comparing two certificates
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
		if size += len(n) + 3; size > maxCertNameBytes {
			l.Truncated = true
			break
		}
		l.DNSNames = append(l.DNSNames, n)
	}
	return l
}

// version says whether other is this certificate (current) or may be another
// issue of it. A certificate is often copied out of its manager's directory
// and served from the copy, and a renewal may add or drop names, so one name
// in common is enough to suspect a copy. A wrong link costs a look; a missing
// one would let the certificate read as unused.
func (l *certLeaf) version(other *certLeaf, known map[string]bool) (is, current bool) {
	switch {
	case other.SHA256 == l.SHA256:
		return true, true
	case known[other.SHA256]: // the file of another lineage that holds the name too
		return false, false
	}
	return slices.ContainsFunc(l.names, func(n string) bool {
		_, shared := slices.BinarySearch(other.names, n)
		return shared
	}), false
}

// askNames lists the names to ask a listener for, and says why the answers
// cannot show the certificate to be unused, if they cannot: a name under a
// wildcard stands in for all of them, and a server may hold the wildcard for
// another one.
func (l *certLeaf) askNames() (names []string, doubt string) {
	for _, n := range l.names {
		if base, wild := strings.CutPrefix(n, "*."); wild {
			n, doubt = "lattice-probe."+base, cmp.Or(doubt, "wildcard")
		}
		if !sniNameRe.MatchString(n) {
			doubt = cmp.Or(doubt, "no_name")
			continue
		}
		names = append(names, n)
	}
	switch {
	case len(names) == 0:
		doubt = "no_name"
	case len(names) > maxLineageNames:
		names, doubt = names[:maxLineageNames], cmp.Or(doubt, "limit")
	}
	return names, doubt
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

// leaf reads the certificate a PEM file starts with, which is the leaf in
// every layout the managers and servers use. A file that starts with anything
// else, a key before the certificate for example, is not read further.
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
	return newCertLeaf(cert), nil
}

// setting returns the first value of key in a "key = value" file, without its
// quotes. The files it reads hold account ids and paths, so only the one value
// asked for leaves this function.
func (f *hostFiles) setting(path, key string) (string, error) {
	file, err := f.open(path, maxSettingBytes)
	if absent(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		k, v, ok := strings.Cut(lines.Text(), "=")
		if ok && strings.TrimSpace(k) == key {
			return strings.Trim(strings.TrimSpace(v), `'"`), nil
		}
	}
	return "", lines.Err()
}

// subdirs lists the directories of a store. A store that is not there holds
// nothing; one that cannot be read is a failure, because the node may keep
// certificates in it.
func (f *hostFiles) subdirs(path string) ([]string, error) {
	entries, err := f.names(path)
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

// readLineages lists what certbot, acme.sh and caddy keep on this host. A
// file that is missing or is no certificate is a fact about the host; any
// other failure is one of the scan, because a lineage left out here would
// read as a host that does not have it.
func readLineages(f *hostFiles) ([]lineage, error) {
	var out []lineage
	// add reads one lineage. optional is for stores that keep other
	// directories next to their lineages.
	add := func(manager, name, certPath, settings, key string, optional bool) error {
		l := lineage{manager: manager, name: strings.ToValidUTF8(name, "_"), renewal: certRenewal{Manager: manager}}
		leaf, err := f.leaf(certPath)
		switch {
		case err == nil:
			l.leaf = leaf
		case !absent(err):
			return fmt.Errorf("read lineage %s of %s: %w", name, manager, err)
		case optional && errors.Is(err, fs.ErrNotExist):
			return nil
		}
		if settings != "" {
			value, err := f.setting(settings, key)
			if err != nil {
				return fmt.Errorf("read lineage %s of %s: %w", name, manager, err)
			}
			if manager == "acme.sh" {
				value = acmeAuthenticator(value)
			}
			if authenticatorRe.MatchString(value) {
				l.renewal.Authenticator = value
			}
		}
		out = append(out, l)
		return nil
	}

	names, err := f.subdirs(certbotLiveDir)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if err := add("certbot", name, filepath.Join(certbotLiveDir, name, "cert.pem"),
			filepath.Join(certbotRenewalDir, name+".conf"), "authenticator", false); err != nil {
			return nil, err
		}
	}

	if names, err = f.subdirs(acmeHomeDir); err != nil {
		return nil, err
	}
	for _, name := range names {
		// acme.sh keeps its CA accounts, hooks and unfinished orders next to
		// the lineages.
		domain := strings.TrimSuffix(name, "_ecc")
		if err := add("acme.sh", name, filepath.Join(acmeHomeDir, name, domain+".cer"),
			filepath.Join(acmeHomeDir, name, domain+".conf"), "Le_Webroot", true); err != nil {
			return nil, err
		}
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
			before := len(out)
			if err := add("caddy", name, filepath.Join(caddyStoreDir, issuer, name, name+".crt"), "", "", true); err != nil {
				return nil, err
			}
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
func (f *hostFiles) crontabMentions(paths []string, needles ...string) *bool {
	found, unknown := false, false
	for _, path := range paths {
		file, err := f.open(path, maxSettingBytes)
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
