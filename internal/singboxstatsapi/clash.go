package singboxstatsapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/LatticeNet/lattice-node-agent/internal/singboxapi"
)

// ClashResult names where the Clash API listens and which inbound its
// process-wide traffic totals belong to.
type ClashResult struct {
	Addr   string
	Secret string
	Path   string // the file that declared the API
	// Inbound is the tag of the only inbound that serves the outside.
	// It is empty when there is not exactly one, and Ambiguous says why.
	Inbound   string
	Ambiguous string
}

// String leaves the secret out, so a logged config cannot carry it.
func (r ClashResult) String() string {
	return fmt.Sprintf("{%s %s %s}", r.Addr, r.Path, r.Inbound)
}

// GoString does the same for %#v.
func (r ClashResult) GoString() string { return r.String() }

// localHelperTypes are the inbounds a node runs on loopback for its own
// processes: a DNS forwarder, a proxy for certbot. Any other type on loopback,
// a vless inbound for example, is a line served through an L4 front such as
// nginx stream, so outside traffic does reach it.
var localHelperTypes = map[string]bool{"direct": true, "http": true, "mixed": true, "socks": true}

// DiscoverClash finds experimental.clash_api in the given config files and the
// inbound its totals can be attributed to. An empty Addr means no file enables
// the API, or the core serves nobody outside this host (a client-mode core),
// so there is no line whose usage could be reported.
//
// Unlike Discover it does not skip a file it cannot read or decode once the
// API is enabled: sing-box merges all its config files, so an unread file may
// hold a second inbound, and the totals would then be charged to the wrong
// line.
func DiscoverClash(files []string) (ClashResult, error) {
	var (
		result  ClashResult
		skipped error
		public  []string
		tun     bool
	)
	for _, path := range files {
		raw, err := readBounded(path)
		if err != nil {
			skipped = err
			continue
		}
		var cfg struct {
			Experimental struct {
				ClashAPI struct {
					ExternalController string `json:"external_controller"`
					Secret             string `json:"secret"`
				} `json:"clash_api"`
			} `json:"experimental"`
			Inbounds []struct {
				Type   string `json:"type"`
				Tag    string `json:"tag"`
				Listen string `json:"listen"`
			} `json:"inbounds"`
			// A WireGuard or Tailscale endpoint accepts traffic like an
			// inbound and is counted in the same totals.
			Endpoints []struct {
				Tag string `json:"tag"`
			} `json:"endpoints"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(raw), &cfg); err != nil {
			// The decoder's message can quote the file, which holds secrets.
			skipped = fmt.Errorf("%s cannot be parsed as JSON", path)
			continue
		}
		for _, in := range cfg.Inbounds {
			if in.Type == "tun" {
				tun = true
				continue
			}
			if ip := net.ParseIP(strings.TrimSpace(in.Listen)); ip != nil && ip.IsLoopback() && localHelperTypes[in.Type] {
				continue
			}
			public = append(public, strings.TrimSpace(in.Tag))
		}
		for _, ep := range cfg.Endpoints {
			public = append(public, strings.TrimSpace(ep.Tag))
		}
		controller := strings.TrimSpace(cfg.Experimental.ClashAPI.ExternalController)
		if controller == "" || result.Addr != "" {
			continue
		}
		addr, err := singboxapi.ValidateLoopbackAddr(controller)
		if err != nil {
			return ClashResult{Path: path}, fmt.Errorf("%s declares experimental.clash_api.external_controller %q: %w", path, controller, err)
		}
		result.Addr, result.Secret, result.Path = addr, strings.TrimSpace(cfg.Experimental.ClashAPI.Secret), path
	}
	switch {
	case result.Addr == "":
		return ClashResult{}, nil
	case skipped != nil:
		return ClashResult{Path: result.Path}, fmt.Errorf("clash_api is enabled in %s but the inbounds are not all known: %w", result.Path, skipped)
	case len(public) == 0:
		return ClashResult{}, nil
	case tun:
		result.Ambiguous = "clash_api reports one total for the whole core and a tun inbound puts this machine's own traffic in it; per-line usage needs experimental.v2ray_api"
	case len(public) == 1 && public[0] != "":
		result.Inbound = public[0]
	case len(public) == 1:
		result.Ambiguous = "the only public inbound has no tag"
	default:
		sort.Strings(public)
		result.Ambiguous = fmt.Sprintf("clash_api reports one total for the whole core and this node has %d public inbounds (%s); per-line usage needs experimental.v2ray_api", len(public), strings.Join(public, ", "))
	}
	return result, nil
}
