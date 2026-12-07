package proxyusage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-node-agent/internal/singboxapi"
	"github.com/LatticeNet/lattice-sdk/model"
)

// ClashTotalsSource collects usage from sing-box's Clash API, for a core built
// without with_v2ray_api (every upstream release binary).
//
// The API has no per-inbound counter, only uploadTotal and downloadTotal for
// the whole core. Those are cumulative and include connections that have
// already closed, so on a node with one public inbound they are that inbound's
// counter, taken at the same point in the router as the V2Ray stats. Summing
// the live connection list instead would lose every connection that opens and
// closes between two polls.
//
// yagni: one public inbound only. A loopback helper inbound on the same core is
// counted into it. Splitting several inbounds needs experimental.v2ray_api.
type ClashTotalsSource struct {
	APIAddr string // loopback host:port of external_controller
	Secret  string
	Inbound string // tag that owns the totals
	Timeout time.Duration
	Now     func() time.Time
}

// LoadClashTotals reads the totals once and reports them as the inbound's
// cumulative counter. Like the V2Ray source it never resets anything and leaves
// diffing and core-restart handling to the server.
func LoadClashTotals(ctx context.Context, source ClashTotalsSource, nodeID string) (model.ProxyUsageSnapshot, error) {
	inbound := strings.TrimSpace(source.Inbound)
	if inbound == "" {
		return model.ProxyUsageSnapshot{}, errors.New("clash api usage needs the inbound tag its totals belong to")
	}
	client, err := singboxapi.New(singboxapi.Config{Addr: source.APIAddr, Secret: source.Secret})
	if err != nil {
		return model.ProxyUsageSnapshot{}, err
	}
	if source.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, source.Timeout)
		defer cancel()
	}
	totals, err := client.Totals(ctx)
	if err != nil {
		return model.ProxyUsageSnapshot{}, fmt.Errorf("sing-box clash api: %w", err)
	}
	return NormalizeSnapshot(model.ProxyUsageSnapshot{
		UserBytes: map[string]int64{},
		InboundTraffic: map[string]model.ProxyTrafficCounter{
			inbound: {Uplink: totals.Upload, Downlink: totals.Download},
		},
	}, nodeID, now(source.Now))
}
