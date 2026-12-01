package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// KernelNetSnapshot holds allowlisted network drop and retransmit counters
// parsed from Linux /proc/net/snmp and /proc/net/netstat.
type KernelNetSnapshot struct {
	UDPInErrors     uint64 `json:"udp_in_errors"`
	UDPRcvbufErrors uint64 `json:"udp_rcvbuf_errors"`
	UDPSndbufErrors uint64 `json:"udp_sndbuf_errors"`
	TCPRetransSegs  uint64 `json:"tcp_retrans_segs"`
	ListenOverflows uint64 `json:"listen_overflows"`
	ListenDrops     uint64 `json:"listen_drops"`
}

// ParseProcNetCounters parses `/proc/net/snmp` and `/proc/net/netstat` paired
// header/value sections and returns the allowlisted drop/retransmit counters.
// Missing optional sections (such as netstat on minimal containers) stay zero
// rather than failing the snapshot.
func ParseProcNetCounters(snmpRaw, netstatRaw []byte) (KernelNetSnapshot, error) {
	snmp, err := parseProcNetKV(snmpRaw)
	if err != nil {
		return KernelNetSnapshot{}, fmt.Errorf("parse /proc/net/snmp: %w", err)
	}
	netstat, err := parseProcNetKV(netstatRaw)
	if err != nil {
		return KernelNetSnapshot{}, fmt.Errorf("parse /proc/net/netstat: %w", err)
	}
	return KernelNetSnapshot{
		UDPInErrors:     snmp["Udp"]["InErrors"],
		UDPRcvbufErrors: snmp["Udp"]["RcvbufErrors"],
		UDPSndbufErrors: snmp["Udp"]["SndbufErrors"],
		TCPRetransSegs:  snmp["Tcp"]["RetransSegs"],
		ListenOverflows: netstat["TcpExt"]["ListenOverflows"],
		ListenDrops:     netstat["TcpExt"]["ListenDrops"],
	}, nil
}

func parseProcNetKV(raw []byte) (map[string]map[string]uint64, error) {
	result := map[string]map[string]uint64{}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) == 1 && strings.TrimSpace(lines[0]) == "" {
		return result, nil
	}
	for i := 0; i+1 < len(lines); i += 2 {
		hdrLine := strings.TrimSpace(lines[i])
		valLine := strings.TrimSpace(lines[i+1])
		hdrPrefix, hdrRest, ok1 := strings.Cut(hdrLine, ":")
		valPrefix, valRest, ok2 := strings.Cut(valLine, ":")
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("malformed proc net line pair at line %d", i+1)
		}
		if hdrPrefix != valPrefix {
			return nil, fmt.Errorf("mismatched section headers %q vs %q", hdrPrefix, valPrefix)
		}
		keys := strings.Fields(hdrRest)
		vals := strings.Fields(valRest)
		if len(keys) != len(vals) {
			return nil, fmt.Errorf("section %s column mismatch: %d keys vs %d values", hdrPrefix, len(keys), len(vals))
		}
		sec := result[hdrPrefix]
		if sec == nil {
			sec = make(map[string]uint64, len(keys))
			result[hdrPrefix] = sec
		}
		for j := range keys {
			// Negative values appear on some legacy /proc counters (e.g., signed 32-bit wrap);
			// clamp negative readings to 0 instead of aborting the entire parse.
			if strings.HasPrefix(vals[j], "-") {
				continue
			}
			n, err := strconv.ParseUint(vals[j], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("section %s field %s: %w", hdrPrefix, keys[j], err)
			}
			sec[keys[j]] = n
		}
	}
	return result, nil
}

// KernelNetCollector reads /proc/net/snmp and /proc/net/netstat and emits
// counter facts for the host entity.
type KernelNetCollector struct {
	SNMPPath    string
	NetstatPath string
	ReadFile    func(string) ([]byte, error)
	Interval    time.Duration
	FactTTL     time.Duration
}

func (c KernelNetCollector) Name() string { return "kernelnet" }

func (c KernelNetCollector) Cadence() time.Duration {
	if c.Interval > 0 {
		return c.Interval
	}
	return 10 * time.Second
}

func (c KernelNetCollector) TTL() time.Duration {
	if c.FactTTL > 0 {
		return c.FactTTL
	}
	return 60 * time.Second
}

func (c KernelNetCollector) Collect(_ context.Context, nodeID string, at time.Time, _ *CommandCache) (model.FactBatch, error) {
	readFile := c.ReadFile
	if readFile == nil {
		readFile = os.ReadFile
	}
	snmpPath := c.SNMPPath
	if snmpPath == "" {
		snmpPath = "/proc/net/snmp"
	}
	netstatPath := c.NetstatPath
	if netstatPath == "" {
		netstatPath = "/proc/net/netstat"
	}
	snmpRaw, err := readFile(snmpPath)
	if err != nil {
		return model.FactBatch{}, fmt.Errorf("read %s: %w", snmpPath, err)
	}
	netstatRaw, err := readFile(netstatPath)
	if err != nil && !os.IsNotExist(err) {
		return model.FactBatch{}, fmt.Errorf("read %s: %w", netstatPath, err)
	}
	snap, err := ParseProcNetCounters(snmpRaw, netstatRaw)
	if err != nil {
		return model.FactBatch{}, err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return model.FactBatch{}, err
	}
	entityID := "node:" + nodeID
	ttlSec := int(c.TTL().Seconds())
	return model.FactBatch{
		NodeID:     nodeID,
		Collector:  c.Name(),
		Schema:     model.GraphSchemaV1,
		ObservedAt: at.UTC(),
		TTLSec:     ttlSec,
		Facts: []model.GraphFact{
			{
				Entity: entityID,
				Key:    "kernel.net_counters",
				Value:  raw,
				TTLSec: ttlSec,
			},
		},
	}, nil
}
