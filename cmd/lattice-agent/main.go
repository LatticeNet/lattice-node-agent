package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/LatticeNet/lattice-node-agent/internal/beacon"
	"github.com/LatticeNet/lattice-node-agent/internal/collect"
	"github.com/LatticeNet/lattice-node-agent/internal/cpclient"
	"github.com/LatticeNet/lattice-node-agent/internal/guardreality"
	"github.com/LatticeNet/lattice-node-agent/internal/hostfacts"
	"github.com/LatticeNet/lattice-node-agent/internal/ipdiscover"
	"github.com/LatticeNet/lattice-node-agent/internal/linechain"
	"github.com/LatticeNet/lattice-node-agent/internal/metrics"
	"github.com/LatticeNet/lattice-node-agent/internal/prefetch"
	"github.com/LatticeNet/lattice-node-agent/internal/prober"
	"github.com/LatticeNet/lattice-node-agent/internal/proxyusage"
	"github.com/LatticeNet/lattice-node-agent/internal/sealkey"
	"github.com/LatticeNet/lattice-node-agent/internal/singboxdiscover"
	"github.com/LatticeNet/lattice-node-agent/internal/singboxlive"
	"github.com/LatticeNet/lattice-node-agent/internal/singboxstatsapi"
	"github.com/LatticeNet/lattice-node-agent/internal/sshwatch"
	"github.com/LatticeNet/lattice-node-agent/internal/taskexec"
	"github.com/LatticeNet/lattice-node-agent/internal/taskoutbox"
	"github.com/LatticeNet/lattice-node-agent/internal/wgrefresh"
	"github.com/LatticeNet/lattice-node-agent/internal/witness"
	"github.com/LatticeNet/lattice-sdk/model"
)

var version = "0.3.10"
var compatServerMin = "v0.2.2-alpha.19"
var compatDashboardMin = "v0.2.2-alpha.7"
var compatChannel = "stable"

type agentCompatibility struct {
	ServerMin    string `json:"server_min"`
	DashboardMin string `json:"dashboard_min"`
	Channel      string `json:"channel"`
	// Features lists node-side supervision contracts this binary keeps. An
	// installer or agent update reads it from -compat-json before writing a
	// unit drop-in that only works with a binary that keeps the contract.
	Features []string `json:"features,omitempty"`
}

func compatibilityPayload() agentCompatibility {
	return agentCompatibility{
		ServerMin:    compatServerMin,
		DashboardMin: compatDashboardMin,
		Channel:      compatChannel,
		Features:     []string{sdNotifyCapability, healthMarkerCapability, witness.Capability, prober.Capability, beacon.Capability},
	}
}

// httpClient bounds every agent request so a hung or black-holed server cannot
// wedge the agent's poll loop indefinitely. The total timeout comfortably
// exceeds task execution because task results are posted separately. It follows
// no redirect.
var httpClient = cpclient.New(30 * time.Second)

const (
	defaultDebugMaxLineBytes    = 4096
	defaultDebugMaxBatchLines   = 100
	debugSinkMaxLines           = 1000
	guardRealityReportTimeout   = 10 * time.Second
	guardManagedSHACapability   = "netguard-managed-sha-v1"
	durableTaskResultCapability = "durable-task-result-v1"
	agentCapabilitiesHeader     = "X-Lattice-Agent-Capabilities"
)

func reportedCapabilities() []string {
	return []string{durableTaskResultCapability, guardManagedSHACapability, witness.Capability}
}

// capabilitiesFor withholds the durable task capability while linechain is
// not ready. Witness mode is a property of the binary, so it is always
// reported: the server reads it before it plans a witness on this node.
func capabilitiesFor(linechainReady bool) []string {
	if linechainReady {
		return reportedCapabilities()
	}
	return []string{guardManagedSHACapability, witness.Capability}
}

type agentConfig struct {
	// Level is the node's own level (LATTICE_LEVEL), a model.AgentLevel*
	// value; empty, in tests that build a bare config, reads as open.
	Level string
	// Freeze is the operator's hand-set freeze (freeze.go).
	Freeze *freezeSwitch
	// Server is the control plane in use: -server, or the fallback the
	// rotation moved to (see controlplane.go).
	Server string
	// FallbackServers is -fallback-servers, comma-separated.
	FallbackServers string
	// AcceptPushedFallbacks is LATTICE_ACCEPT_PUSHED_FALLBACKS=1: the node
	// also uses, and stores, the fallback list its server sends.
	AcceptPushedFallbacks bool
	// planes is the control-plane rotation; nil only in tests that build a
	// bare config.
	planes *controlPlanes
	// NodeID is the active node ID: -node-id, or the canonical ID the server
	// rekeyed this node to (see canonical_node_id.go).
	NodeID             string
	Token              string
	Interval           time.Duration
	ReportGuardReality bool
	AllowExec          bool
	AllowRoot          bool
	NoExec             bool
	// NoBeacon is the node veto of design 29 D3: the beacon responder never
	// binds, whatever the server's configuration says. The beacon client
	// only sends and keeps running.
	NoBeacon bool
	// Beacon is the node's beacon responder and client. It holds path keys
	// in memory only; nil only in tests that build a bare config.
	Beacon *beacon.Node
	// NoPrefetch is the node veto on agent update prefetch (design 31, S4):
	// no update binary is downloaded before its task, and no kept download
	// is removed, whatever the server names.
	NoPrefetch bool
	// NoLogTail is the node veto on log tailing: no log source is tailed,
	// whatever the server assigns, and each is reported as refused.
	NoLogTail bool
	// Prefetch downloads the binary of this node's open agent update in the
	// background; nil only in tests that build a bare config.
	Prefetch            *prefetch.Prefetcher
	TaskCgroupRoot      string
	TaskCgroupMemoryMax string
	TaskCgroupPidsMax   string
	TaskCgroupCPUMax    string
	TaskWorkRoot        string
	AllowTerminal       bool
	// TerminalTransport selects how an accepted terminal session moves bytes:
	// "poll" (default, legacy HTTP store-and-forward) or "stream" (agent-dialed
	// WebSocket bridge). Normalized after flag parsing; unknown values fall back
	// to "poll".
	TerminalTransport  string
	Debug              bool
	LocalDebug         bool
	ServerDebug        bool
	DebugCollect       bool
	DebugMaxLineBytes  int
	DebugMaxBatchLines int
	DebugSink          *debugSink
	// SelfcheckControlPlane runs a one-shot, unauthenticated reachability check
	// against /api/health and exits. It is used by rollback-protected firewall
	// apply tasks so the task shell never needs a node bearer token.
	SelfcheckControlPlane bool
	// UpdateNFTDomainSet runs a one-shot hostname -> nft named-set update and
	// exits. It is used by rollback-protected firewall apply tasks before the
	// control-plane selfcheck; it does not require or send the node token.
	UpdateNFTDomainSet bool
	// AllowInsecureHTTP opts in to sending the node token over a non-loopback
	// http:// server URL. Default false: the agent refuses such a config because
	// the Authorization: Bearer token would travel in cleartext.
	AllowInsecureHTTP   bool
	PublicIP            string
	PublicIPv6          string
	LatticeIdentityUUID string
	IPMode              string
	IPResolvers         string
	staticPublicIP      string
	staticPublicIPv6    string
	ipScript            string
	// startup* preserve the launch-time IP flags so a server-pushed NodeIPConfig
	// override can be cleared back to them.
	startupIPMode         string
	startupIPResolvers    string
	startupStaticPubV4    string
	startupStaticPubV6    string
	startupIPScript       string
	InternalIP            string
	InternalIPv6          string
	WireGuardIP           string
	WGPublicKey           string
	WGEndpoint            string
	WGPort                int
	SSHAlerts             bool
	NFTDomainHost         string
	NFTFamily             string
	NFTTable              string
	NFTSet                string
	NFTSet6               string
	ProxyUsageFile        string
	ProxyUsageURL         string
	ProxyUsageSecret      string
	ProxyUsageSecretFile  string
	ProxyUsageTimeout     time.Duration
	ProxyUsageXrayAPI     string
	ProxyUsageXrayBin     string
	ProxyUsageXrayPattern string
	SingBoxStatsAPI       string
	// SingBoxStatsAPIDiscovered is the stats API address read from the on-box
	// sing-box config when -singbox-discover is on and no usage source is
	// configured. It is refreshed every interval and never reported as
	// configuration: the explicit flag, env, or profile value always wins.
	SingBoxStatsAPIDiscovered string
	// SingBoxClashDiscovered is the fallback for a core built without
	// with_v2ray_api: its Clash API, found the same way and under the same
	// rules, and used only when no stats API is declared.
	SingBoxClashDiscovered singboxstatsapi.ClashResult
	SingBoxDiscover        bool
	SingBoxBin             string
	SingBoxMeta            string
	ReportFacts            bool
	DisableCollectors      string
	CertTargets            string
	LogStateDir            string
	LogPathAllow           string // the node's own log allowlist beyond /var/log/; the server cannot widen it
	TaskOutboxDir          string
	LinechainTxnDir        string
	LinechainReady         bool
	// WGReresolveInterval is how often WireGuard peers with a DNS endpoint
	// are re-resolved; 0 disables it.
	WGReresolveInterval time.Duration
	// SealPublicKey is the age recipient of the node's seal key, reported
	// on hello and heartbeat; empty without a state directory.
	SealPublicKey string

	// SingBoxScriptCaps is what the node's sb script reports it can do, as
	// "sb:<cap>" names from a fixed allowlist (sbcaps.go). Empty without
	// -singbox-discover or with a script that has no caps verb.
	SingBoxScriptCaps []string
}

type agentRuntimePayload struct {
	AllowExec             bool      `json:"allow_exec"`
	AllowRootExec         bool      `json:"allow_root_exec"`
	NoExec                bool      `json:"no_exec"`
	AllowTerminal         bool      `json:"allow_terminal"`
	TerminalTransport     string    `json:"terminal_transport,omitempty"`
	TaskSandbox           string    `json:"task_sandbox,omitempty"`
	TaskSandboxFeatures   []string  `json:"task_sandbox_features,omitempty"`
	TaskSandboxWarning    string    `json:"task_sandbox_warning,omitempty"`
	SSHAlerts             bool      `json:"ssh_alerts"`
	SingBoxDiscover       bool      `json:"singbox_discover"`
	SingBoxBin            string    `json:"singbox_bin,omitempty"`
	ProxyUsageFile        string    `json:"proxy_usage_file,omitempty"`
	ProxyUsageURL         string    `json:"proxy_usage_url,omitempty"`
	ProxyUsageXrayAPI     string    `json:"proxy_usage_xray_api,omitempty"`
	ProxyUsageXrayBin     string    `json:"proxy_usage_xray_bin,omitempty"`
	ProxyUsageXrayPattern string    `json:"proxy_usage_xray_pattern,omitempty"`
	SingBoxStatsAPI       string    `json:"singbox_stats_api,omitempty"`
	ReportedAt            time.Time `json:"reported_at,omitempty"`
}

func main() {
	// If this process was re-executed as the task-execution rlimit shim, handle
	// it before anything else: the shim applies resource limits and execs the
	// target interpreter, never returning. On non-Linux this is a no-op.
	if taskexec.MaybeRunChildShim(os.Args) {
		return
	}

	var cfg agentConfig
	var printVersion bool
	var printCompat bool
	var printGuardManagedSHA bool
	var printFacts bool
	var applyLinechain bool
	var witnessConfig string
	var witnessCheck bool
	var witnessLeasePubKey string
	flag.StringVar(&cfg.Server, "server", env("LATTICE_SERVER", "http://127.0.0.1:8088"), "server base URL")
	flag.StringVar(&cfg.FallbackServers, "fallback-servers", os.Getenv("LATTICE_FALLBACK_SERVERS"), "comma-separated fallback control-plane base URLs, tried in order when -server stops answering (the server can add more only with LATTICE_ACCEPT_PUSHED_FALLBACKS=1)")
	flag.DurationVar(&cfg.WGReresolveInterval, "wg-reresolve-interval", envDuration("LATTICE_WG_RERESOLVE_INTERVAL", wgrefresh.DefaultInterval), "re-resolve WireGuard wg0 peers whose endpoint is a DNS name this often, when /etc/wireguard/wg0.conf and wg exist (0 disables)")
	flag.StringVar(&cfg.NodeID, "node-id", os.Getenv("LATTICE_NODE_ID"), "node id")
	flag.StringVar(&cfg.Token, "token", os.Getenv("LATTICE_NODE_TOKEN"), "node enrollment token")
	flag.DurationVar(&cfg.Interval, "interval", 10*time.Second, "metrics interval")
	// On by default. 0.3.5 shipped this as opt-in and no unit on the fleet
	// set it, so every node stopped reporting the day it rolled out and the
	// console showed week-old firewall evidence without saying so.
	// LATTICE_REPORT_GUARD_REALITY=0 opts a node out.
	flag.BoolVar(&cfg.ReportGuardReality, "report-guard-reality", os.Getenv("LATTICE_REPORT_GUARD_REALITY") != "0", "report read-only NetGuard reality each interval (LATTICE_REPORT_GUARD_REALITY=0 disables)")
	flag.BoolVar(&cfg.AllowExec, "allow-exec", os.Getenv("LATTICE_AGENT_ALLOW_EXEC") == "1", "allow bounded task execution")
	// -allow-root-exec opts in to running operator scripts while the agent is
	// uid 0. Without it, a root agent refuses tasks rather than executing
	// arbitrary scripts with full host privileges. Required for tasks that
	// genuinely need root (e.g. nft/wg manipulation).
	flag.BoolVar(&cfg.AllowRoot, "allow-root-exec", os.Getenv("LATTICE_AGENT_ALLOW_ROOT_EXEC") == "1", "permit task execution when the agent runs as root (uid 0)")
	// -no-exec is a hard kill switch: it disables task execution entirely,
	// overriding -allow-exec. Use it to neutralize a node without redeploying.
	flag.BoolVar(&cfg.NoExec, "no-exec", os.Getenv("LATTICE_NO_EXEC") == "1", "disable all task execution (kill switch; overrides -allow-exec)")
	flag.BoolVar(&cfg.NoBeacon, "no-beacon", envVeto("LATTICE_NO_BEACON"), "never open the measurement beacon's UDP socket, whatever the server configures (node veto; beacon checks from this node still run)")
	flag.BoolVar(&cfg.NoPrefetch, "no-prefetch", envVeto("LATTICE_NO_PREFETCH"), "never download an agent update binary before its task runs, whatever the server names (node veto; the update task still downloads it)")
	flag.BoolVar(&cfg.NoLogTail, "no-log-tail", envVeto("LATTICE_NO_LOG_TAIL"), "never tail a log file, whatever the server assigns (node veto; each assigned source is reported as refused)")
	flag.StringVar(&cfg.TaskCgroupRoot, "task-cgroup-root", os.Getenv("LATTICE_TASK_CGROUP_ROOT"), "Linux cgroup v2 root for per-task caps; use \"auto\" for the agent service cgroup or leave empty to disable")
	flag.StringVar(&cfg.TaskCgroupMemoryMax, "task-cgroup-memory-max", env("LATTICE_TASK_CGROUP_MEMORY_MAX", taskexec.DefaultCgroupMemoryMax), "memory.max value for per-task cgroups when -task-cgroup-root is set")
	flag.StringVar(&cfg.TaskCgroupPidsMax, "task-cgroup-pids-max", env("LATTICE_TASK_CGROUP_PIDS_MAX", taskexec.DefaultCgroupPidsMax), "pids.max value for per-task cgroups when -task-cgroup-root is set")
	flag.StringVar(&cfg.TaskCgroupCPUMax, "task-cgroup-cpu-max", env("LATTICE_TASK_CGROUP_CPU_MAX", taskexec.DefaultCgroupCPUMax), "cpu.max value for per-task cgroups when -task-cgroup-root is set")
	flag.StringVar(&cfg.TaskWorkRoot, "task-work-root", os.Getenv("LATTICE_TASK_WORK_ROOT"), "absolute directory for private per-task workdirs (empty uses OS temp dir)")
	flag.BoolVar(&cfg.AllowTerminal, "allow-terminal", os.Getenv("LATTICE_AGENT_ALLOW_TERMINAL") == "1", "allow audited interactive terminal sessions (high risk; runs as the agent user)")
	flag.StringVar(&cfg.TerminalTransport, "terminal-transport", env("LATTICE_TERMINAL_TRANSPORT", terminalTransportPoll), "terminal transport when -allow-terminal is set: \"poll\" (default) or \"stream\" (agent-dialed WebSocket)")
	flag.BoolVar(&cfg.LocalDebug, "debug", os.Getenv("LATTICE_AGENT_DEBUG") == "1", "enable verbose non-secret diagnostics")
	flag.BoolVar(&cfg.SelfcheckControlPlane, "selfcheck-controlplane", false, "run one-shot unauthenticated /api/health reachability check and exit")
	flag.BoolVar(&cfg.UpdateNFTDomainSet, "update-nft-domain-set", false, "resolve a hostname and update existing nft control-plane named sets, then exit")
	flag.StringVar(&cfg.NFTDomainHost, "host", "", "hostname for -update-nft-domain-set")
	flag.StringVar(&cfg.NFTFamily, "family", "inet", "nft family for -update-nft-domain-set (inet, ip, or ip6)")
	flag.StringVar(&cfg.NFTTable, "table", "", "nft table for -update-nft-domain-set")
	flag.StringVar(&cfg.NFTSet, "set", "", "IPv4 nft set for -update-nft-domain-set")
	flag.StringVar(&cfg.NFTSet6, "set6", "", "IPv6 nft set for -update-nft-domain-set")
	// -allow-insecure-http is an explicit escape hatch to permit a non-loopback
	// http:// -server. Off by default: sending the node token in the bearer
	// header over cleartext to a remote host leaks it. Operators should use
	// https:// instead; this flag exists only for deliberate, isolated setups.
	flag.BoolVar(&cfg.AllowInsecureHTTP, "allow-insecure-http", os.Getenv("LATTICE_ALLOW_INSECURE_HTTP") == "1", "permit a non-loopback http:// server URL (leaks the node token in cleartext; use https:// instead)")
	flag.StringVar(&cfg.PublicIP, "public-ip", os.Getenv("LATTICE_PUBLIC_IP"), "public IPv4 metadata (server observes source IP if empty)")
	flag.StringVar(&cfg.PublicIPv6, "public-ip6", os.Getenv("LATTICE_PUBLIC_IP6"), "public IPv6 metadata")
	flag.StringVar(&cfg.IPMode, "ip-mode", env("LATTICE_IP_MODE", "auto"), "public IP discovery: auto (static override else resolver) | static | resolver")
	flag.StringVar(&cfg.IPResolvers, "ip-resolvers", os.Getenv("LATTICE_IP_RESOLVERS"), "comma-separated IP-echo resolver URLs (overrides built-in defaults)")
	flag.StringVar(&cfg.ipScript, "ip-script", os.Getenv("LATTICE_IP_SCRIPT"), "custom public-IP discovery script for -ip-mode=script (requires -allow-exec, and -allow-root-exec when running as root)")
	flag.StringVar(&cfg.WireGuardIP, "wg-ip", os.Getenv("LATTICE_WG_IP"), "WireGuard IP metadata")
	flag.BoolVar(&cfg.SSHAlerts, "ssh-alerts", os.Getenv("LATTICE_SSH_ALERTS") == "1", "report sshd accepted logins as events")
	flag.StringVar(&cfg.WGPublicKey, "wg-pubkey", os.Getenv("LATTICE_WG_PUBKEY"), "WireGuard public key (for mesh planning)")
	flag.StringVar(&cfg.WGEndpoint, "wg-endpoint", os.Getenv("LATTICE_WG_ENDPOINT"), "WireGuard public endpoint host:port (empty for dial-out-only nodes)")
	flag.IntVar(&cfg.WGPort, "wg-port", envInt("LATTICE_WG_PORT"), "WireGuard listen port")
	flag.StringVar(&cfg.ProxyUsageFile, "proxy-usage-file", os.Getenv("LATTICE_PROXY_USAGE_FILE"), "optional JSON proxy usage snapshot file to report each interval")
	flag.StringVar(&cfg.ProxyUsageURL, "proxy-usage-url", os.Getenv("LATTICE_PROXY_USAGE_URL"), "optional loopback HTTP JSON proxy usage source to report each interval")
	flag.StringVar(&cfg.ProxyUsageSecret, "proxy-usage-secret", os.Getenv("LATTICE_PROXY_USAGE_SECRET"), "optional bearer secret for -proxy-usage-url (prefer -proxy-usage-secret-file for services)")
	flag.StringVar(&cfg.ProxyUsageSecretFile, "proxy-usage-secret-file", os.Getenv("LATTICE_PROXY_USAGE_SECRET_FILE"), "optional file containing bearer secret for -proxy-usage-url")
	flag.DurationVar(&cfg.ProxyUsageTimeout, "proxy-usage-timeout", envDuration("LATTICE_PROXY_USAGE_TIMEOUT", 3*time.Second), "timeout for -proxy-usage-url and -proxy-usage-xray-api")
	flag.StringVar(&cfg.ProxyUsageXrayAPI, "proxy-usage-xray-api", os.Getenv("LATTICE_PROXY_USAGE_XRAY_API"), "optional loopback host:port of the xray API inbound; the agent runs `xray api statsquery` against it each interval (no new dependency; see ADR-003)")
	flag.StringVar(&cfg.SingBoxStatsAPI, "singbox-stats-api", os.Getenv("LATTICE_SINGBOX_STATS_API"), "optional loopback host:port of the sing-box experimental stats API; the agent issues read-only gRPC QueryStats against it each interval (vendored proto; see ADR-004)")
	flag.StringVar(&cfg.ProxyUsageXrayBin, "proxy-usage-xray-bin", os.Getenv("LATTICE_PROXY_USAGE_XRAY_BIN"), "xray binary for -proxy-usage-xray-api (default \"xray\" resolved on PATH)")
	flag.StringVar(&cfg.ProxyUsageXrayPattern, "proxy-usage-xray-pattern", os.Getenv("LATTICE_PROXY_USAGE_XRAY_PATTERN"), "optional stat-name filter for -proxy-usage-xray-api (default \"user>>>\")")
	flag.BoolVar(&cfg.SingBoxDiscover, "singbox-discover", os.Getenv("LATTICE_SINGBOX_DISCOVER") == "1", "report on-box sing-box nodes each interval by running read-only `sb --json list` (adoption bridge; read-only, no node mutation)")
	flag.StringVar(&cfg.SingBoxBin, "singbox-bin", env("LATTICE_SINGBOX_BIN", "sb"), "sb management binary for -singbox-discover (default \"sb\" resolved on PATH)")
	flag.StringVar(&cfg.SingBoxMeta, "singbox-meta", env("LATTICE_SINGBOX_META", ""), "design-15 sing-box sidecar metadata path for -singbox-discover (default /etc/sing-box/lattice-metadata.json)")
	flag.StringVar(&cfg.LogStateDir, "log-state-dir", os.Getenv("LATTICE_LOG_STATE_DIR"), "directory for log-tail checkpoints (empty disables checkpoint persistence; sources still tail from end)")
	flag.StringVar(&cfg.LogPathAllow, "log-path-allow", os.Getenv("LATTICE_LOG_PATH_ALLOW"), "comma-separated absolute files or directories the node may tail logs from besides /var/log/, each taken whole; the built-in /var/log/ leaves out "+strings.Join(defaultLogPathDeny, " ")+", which the node allows only by listing the file itself or a directory inside /var/log/ that holds it (listing /var/log/ or a parent of it keeps them out); the server cannot widen it")
	flag.StringVar(&cfg.TaskOutboxDir, "task-outbox-dir", os.Getenv("LATTICE_TASK_OUTBOX_DIR"), "base directory for durable task-result journals (default: log state dir, or the user cache directory for manual runs)")
	flag.StringVar(&cfg.LinechainTxnDir, "linechain-txn-dir", os.Getenv("LATTICE_LINECHAIN_TXN_DIR"), "private directory for crash-recoverable linechain transactions")
	flag.BoolVar(&applyLinechain, "linechain-apply", false, "apply one bounded linechain document from stdin and exit")
	flag.BoolVar(&printVersion, "version", false, "print lattice-agent version and exit")
	flag.BoolVar(&printCompat, "compat-json", false, "print embedded server/dashboard compatibility metadata and exit")
	flag.StringVar(&witnessConfig, "witness", "", "run as the control-plane witness with this config file (its own process and unit; needs no node token)")
	flag.BoolVar(&witnessCheck, "witness-check", false, "with -witness: validate the config and the device key file, print a summary without the key, and exit")
	flag.StringVar(&witnessLeasePubKey, "witness-lease-pubkey", os.Getenv("LATTICE_WITNESS_LEASE_PUBKEY"), "with -witness: operator Ed25519 public key (hex or base64) that signs maintenance leases; overrides the config's lease_pubkey")
	flag.BoolVar(&printGuardManagedSHA, "guard-managed-sha", false, "print the canonical SHA-256 of the managed lattice_guard nft table and exit")
	flag.BoolVar(&printFacts, "print-facts", false, "run the read-only host fact collectors once, print JSON batches to stdout, and exit")
	flag.BoolVar(&cfg.ReportFacts, "report-facts", reportFactsDefault(runtime.GOOS), "report services, containers and socket health to /api/agent/facts (on by default on Linux)")
	flag.StringVar(&cfg.DisableCollectors, "disable-collectors", os.Getenv("LATTICE_DISABLE_COLLECTORS"), "comma-separated collector names to disable (node veto; e.g. containers,units,sockmem,kernelnet,certs)")
	flag.StringVar(&cfg.CertTargets, "cert-targets", os.Getenv("LATTICE_CERT_TARGETS"), "comma-separated TLS endpoints to watch besides the certificates found on this host (host:port@sni)")
	flag.Parse()
	if printVersion {
		fmt.Println(version)
		return
	}
	if printCompat {
		if err := json.NewEncoder(os.Stdout).Encode(compatibilityPayload()); err != nil {
			log.Fatalf("compatibility encode failed: %v", err)
		}
		return
	}
	if printGuardManagedSHA {
		if err := writeGuardManagedSHA(context.Background(), os.Stdout, guardreality.CollectManagedTableSHA); err != nil {
			log.Fatalf("guard managed SHA collection failed: %v", err)
		}
		return
	}
	if printFacts {
		nodeID := cfg.NodeID
		if nodeID == "" {
			if host, err := os.Hostname(); err == nil && host != "" {
				nodeID = host
			} else {
				nodeID = "local"
			}
		}
		sched := buildFactScheduler(context.Background(), nodeID, cfg.DisableCollectors, cfg.CertTargets, true)
		results := sched.Tick(context.Background(), false)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			log.Fatalf("print-facts encode failed: %v", err)
		}
		return
	}
	if witnessConfig != "" || witnessCheck {
		if err := runWitnessMode(witnessConfig, witnessLeasePubKey, witnessCheck, os.Stdout); err != nil {
			log.Fatalf("witness: %v", err)
		}
		return
	}
	if applyLinechain {
		dir, err := linechainTransactionDir(cfg)
		if err != nil {
			log.Fatalf("linechain transaction path failed: %v", err)
		}
		manager, err := linechain.OpenHelper(dir)
		if err != nil {
			log.Fatalf("linechain transaction manager failed: %v", err)
		}
		defer manager.Close()
		if err := manager.ConfigureLayout(os.Getenv("LATTICE_LINECHAIN_CONFIG_DIR"), os.Getenv("LATTICE_LINECHAIN_SIDECAR_PATH")); err != nil {
			log.Fatalf("linechain local layout failed: %v", err)
		}
		if err := manager.Apply(context.Background(), os.Stdin, os.Getenv("LATTICE_TASK_ID"), os.Getenv("LATTICE_TASK_LEASE_ID"), os.Getenv("LATTICE_LINECHAIN_TASK_SCRIPT_SHA256")); err != nil {
			log.Fatalf("linechain apply failed: %v", err)
		}
		return
	}
	cfg.AcceptPushedFallbacks = os.Getenv(acceptPushedFallbacksEnv) == "1"
	level, err := parseLevel(os.Getenv(levelEnv))
	// The two one-shot modes below serve scripts already running on the node
	// and take no orders, so they do not depend on the level.
	if err != nil && !cfg.UpdateNFTDomainSet && !cfg.SelfcheckControlPlane {
		log.Fatalf("refusing to start: %v", err)
	}
	cfg.Level = level
	applyLevel(&cfg)
	executable, err := os.Executable()
	if err != nil {
		log.Printf("warning: cannot find the running binary, so no %s file is looked for beside it: %v", freezeFileName, err)
	}
	cfg.Freeze = newFreezeSwitch(os.Getenv("LATTICE_HOME"), executable)
	cfg.Debug = cfg.LocalDebug
	cfg.DebugMaxLineBytes = defaultDebugMaxLineBytes
	cfg.DebugMaxBatchLines = defaultDebugMaxBatchLines
	cfg.DebugSink = newDebugSink(debugSinkMaxLines)
	// Preserve the operator's static -public-ip flags; "auto"/"resolver" modes
	// may overwrite the effective cfg.PublicIP with a discovered value.
	cfg.staticPublicIP = cfg.PublicIP
	cfg.staticPublicIPv6 = cfg.PublicIPv6
	// Snapshot the launch-time IP flags so a server-pushed override is revertible.
	cfg.startupIPMode = cfg.IPMode
	cfg.startupIPResolvers = cfg.IPResolvers
	cfg.startupStaticPubV4 = cfg.staticPublicIP
	cfg.startupStaticPubV6 = cfg.staticPublicIPv6
	cfg.startupIPScript = cfg.ipScript
	// The kill switch wins over the enable flag.
	if cfg.NoExec {
		cfg.AllowExec = false
		cfg.AllowTerminal = false
	}
	// The beacon veto is fixed here, before anything could bind: the
	// responder built with it never opens a socket.
	cfg.Beacon = beacon.NewNode(cfg.NoBeacon)
	if cfg.NoBeacon {
		log.Printf("beacon: -no-beacon set; the responder will not listen whatever the server configures")
	}
	if cfg.UpdateNFTDomainSet {
		if err := updateNFTDomainSet(context.Background(), nftDomainSetConfig{
			Host: cfg.NFTDomainHost, Family: cfg.NFTFamily, Table: cfg.NFTTable, Set: cfg.NFTSet, Set6: cfg.NFTSet6,
		}, lookupIPAddrs, runNFTCommand); err != nil {
			log.Fatalf("nft domain set update failed: %v", err)
		}
		log.Printf("nft domain set updated: family=%s table=%s set=%s set6=%s host=%s", cfg.NFTFamily, cfg.NFTTable, cfg.NFTSet, cfg.NFTSet6, cfg.NFTDomainHost)
		return
	}
	cfg.Server = strings.TrimRight(cfg.Server, "/")
	cfg.TerminalTransport = strings.ToLower(strings.TrimSpace(cfg.TerminalTransport))
	if cfg.TerminalTransport != terminalTransportStream {
		cfg.TerminalTransport = terminalTransportPoll
	}
	// Fail closed if the node token would be sent over cleartext http:// to a
	// non-loopback host. Loopback http:// is fine; anything else must use https://
	// unless the operator explicitly opted in with -allow-insecure-http.
	if err := checkServerTransport(cfg.Server, cfg.AllowInsecureHTTP); err != nil {
		log.Fatalf("refusing to start: %v", err)
	}
	if cfg.SelfcheckControlPlane {
		if err := selfcheckControlPlane(cfg.Server); err != nil {
			log.Fatalf("control-plane selfcheck failed: %v", err)
		}
		log.Printf("control-plane selfcheck ok: %s/api/health", cfg.Server)
		return
	}
	if err := resolveProxyUsageSecret(&cfg); err != nil {
		log.Fatalf("invalid proxy usage secret config: %v", err)
	}
	if err := validateProxyUsageConfig(cfg); err != nil {
		log.Fatalf("invalid proxy usage config: %v", err)
	}
	stateDir := agentStateDir(cfg)
	if cfg.Token == "" || (cfg.NodeID == "" && stateDir == "") {
		log.Fatal("node-id and token are required")
	}
	// The outbox is keyed by the enrollment node ID, not the canonical one,
	// so results journaled before a rekey are still found after a restart.
	enrollCfg := cfg
	cfg.NodeID = startupNodeID(cfg.NodeID, stateDir)
	if cfg.NodeID == "" {
		log.Fatal("node-id and token are required")
	}
	if enrollCfg.NodeID == "" {
		enrollCfg.NodeID = cfg.NodeID
	}
	cfg.planes = openControlPlanes(cfg, stateDir)
	if fallbacks := cfg.planes.servers()[1:]; len(fallbacks) > 0 {
		log.Printf("control plane: primary %s, fallbacks %s", cfg.Server, strings.Join(fallbacks, ", "))
	}
	if cfg.Level == model.AgentLevelPrivate {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		runPrivate(ctx, cfg, model.AgentPrivateHeartbeat)
		return
	}
	if cfg.Level != model.AgentLevelOpen {
		log.Printf("lattice-agent level=%s: not taken or reported on this node: %s", cfg.Level, strings.Join(model.AgentWithheldAt(cfg.Level), ", "))
	}
	if stateDir != "" {
		if key, created, err := sealkey.LoadOrCreate(stateDir); err != nil {
			log.Printf("warning: seal key unavailable, sealed secrets cannot reach this node: %v", err)
		} else {
			cfg.SealPublicKey = key.PublicKey()
			if created {
				log.Printf("seal key created: %s", filepath.Join(stateDir, sealkey.FileName))
			}
		}
	}
	outboxDir, err := taskResultOutboxDir(enrollCfg)
	if err != nil {
		log.Fatalf("task result outbox path failed: %v", err)
	}
	taskResults, err := taskoutbox.Open(outboxDir)
	if err != nil {
		log.Fatalf("task result outbox initialization failed: %v", err)
	}
	defer taskResults.Close()
	linechainDir, err := linechainTransactionDir(cfg)
	if err != nil {
		log.Fatalf("linechain transaction path failed: %v", err)
	}
	linechainManager, err := linechain.Open(linechainDir)
	if err != nil {
		log.Fatalf("linechain transaction manager initialization failed: %v", err)
	}
	defer linechainManager.Close()
	linechainConfigDir, linechainSidecarPath, layoutErr := singboxdiscover.ResolveRuntimeLayout(cfg.SingBoxMeta)
	if layoutErr != nil {
		log.Printf("warning: durable linechain tasks disabled: %v", layoutErr)
	} else if err := linechainManager.ConfigureLayout(linechainConfigDir, linechainSidecarPath); err != nil {
		log.Printf("warning: durable linechain tasks disabled: %v", err)
	} else {
		cfg.LinechainReady = true
	}
	// Local state is open: tell systemd the agent has started. That needs a
	// unit that grants a notify socket; without one it does nothing.
	health := newLoopHealth(nil)
	if err := sdNotify("READY=1"); err == nil {
		log.Printf("lattice-agent notified systemd: ready")
	}
	// The heartbeat normally starts right after hello, as the first metrics
	// report always has. When durable recovery blocks startup it starts
	// before hello instead, so the node reads "online, recovery blocked" with
	// the reason rather than "offline". IPs are resolved first so that early
	// beat does not report empty addresses. The watchdog, which judges local
	// progress only, is armed once recovery has finished.
	refreshIPs(&cfg)
	beat := newHeartbeat(cfg, health)
	cfg.Beacon.SetOnChange(beat.nudgeNow)
	recoverThenSupervise(health, beat, func() error {
		return requireLinechainRecovered(context.Background(), linechainManager, taskResults, cfg.NodeID)
	}, func() { time.Sleep(cfg.Interval) }, func() {
		if wd := armWatchdog(sdNotify); wd > 0 {
			log.Printf("lattice-agent watchdog armed: timeout=%s stall_bound=%s", wd, loopStallBound(cfg.Interval))
			go runWatchdog(context.Background(), health, wd, loopStallBound(cfg.Interval), sdNotify)
		}
	})
	agentBinary, err := os.Executable()
	if err != nil {
		log.Fatalf("resolve lattice-agent executable failed: %v", err)
	}
	if !filepath.IsAbs(agentBinary) {
		log.Fatalf("resolved lattice-agent executable is not absolute: %q", agentBinary)
	}
	if cfg.AllowTerminal && os.Geteuid() == 0 && !cfg.AllowRoot {
		log.Printf("warning: terminal sessions disabled because agent is running as root without -allow-root-exec")
		cfg.AllowTerminal = false
	}
	debugf(cfg, "debug enabled: node=%s server=%s interval=%s report_guard_reality=%v allow_exec=%v allow_root_exec=%v allow_terminal=%v ssh_alerts=%v", cfg.NodeID, cfg.Server, cfg.Interval, cfg.ReportGuardReality, cfg.AllowExec, cfg.AllowRoot, cfg.AllowTerminal, cfg.SSHAlerts)
	// Probe interpreter availability once at startup so operators learn early
	// which allowlisted interpreters are missing, rather than only discovering it
	// when a task fails. Non-fatal; task-time resolution is unchanged.
	if missing := taskexec.MissingInterpreters(); len(missing) > 0 {
		log.Printf("warning: allowlisted interpreters not found on PATH: %s (tasks using them will fail until installed)", strings.Join(missing, ", "))
	}
	refreshIPs(&cfg)
	sbCaps := newSingBoxCapsProbe()
	sbCaps.refresh(&cfg)
	beat.setConfig(cfg)
	helloFrozen := cfg.frozen() // what the last hello said
	// KI-12: a control plane that is down at boot no longer kills the agent.
	// Hello rotates across the primary and the fallbacks with a jittered
	// backoff until one takes it; the startup phases keep the default signal
	// action, so SIGTERM still ends the wait at once.
	helloWithFailover(&cfg, cfg.planes, health, sendHello, func(d time.Duration) bool {
		time.Sleep(d)
		return true
	})
	beat.setConfig(cfg)
	if err := writeHealthMarker(version); err != nil {
		log.Printf("warning: health marker not written, an update guard will restore the previous binary: %v", err)
	}
	cfg.Prefetch = newPrefetcher(cfg, beat.nudgeNow)
	if cfg.NoPrefetch {
		log.Printf("prefetch: -no-prefetch set; update binaries are downloaded only by their tasks")
	}
	if cfg.NoLogTail {
		log.Printf("log tail: -no-log-tail set; no log source is tailed, and each is reported as refused")
	}
	var configLog configFetchLog
	agentCfg, err := fetchAgentConfig(cfg)
	configLog.note(err)
	if err == nil {
		prevID := cfg.NodeID
		applyAgentConfig(&cfg, agentCfg)
		cfg.Prefetch.SetEndpoint(cfg.Server, cfg.NodeID)
		cfg.Prefetch.Update(agentCfg.AgentUpdate)
		if cfg.NodeID != prevID {
			_ = sendHello(cfg)
		}
	}
	beat.setConfig(cfg)
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	log.Printf("lattice-agent connected node=%s server=%s report_guard_reality=%v allow_exec=%v allow_root_exec=%v task_cgroup=%v task_work_root=%v allow_terminal=%v terminal_transport=%s debug=%v level=%s", cfg.NodeID, cfg.Server, cfg.ReportGuardReality, cfg.AllowExec, cfg.AllowRoot, cfg.taskCgroupConfig().Root != "", strings.TrimSpace(cfg.TaskWorkRoot) != "", cfg.AllowTerminal, cfg.TerminalTransport, cfg.Debug, cfg.Level)
	if cfg.SSHAlerts {
		// The heartbeat holds the latest config, so a login is reported to
		// the control plane in use under the active node ID.
		go watchSSHLogins(runCtx, beat.config)
	}
	startWGRefresh(runCtx, cfg)
	// Created before the terminal loop because that loop owns the shared
	// control socket, which is how a pushed trace policy reaches the collector.
	traceCollector := newTraceCollector(cfg)
	defer traceCollector.stop()
	// The collector's status rides the metrics beat, and a state change
	// beats at once instead of waiting up to one interval.
	traceCollector.setOnStateChange(beat.nudgeNow)
	beat.setTraceStatus(traceCollector.Status)
	var terminals *terminalManager
	if cfg.AllowTerminal {
		// The control socket is shared, so a pushed trace policy arrives here.
		// It is the same path the poll takes, just without the wait.
		terminals = newTerminalManager(cfg, func(ctx context.Context, tc model.TraceAgentConfig) {
			traceCollector.applyConfig(ctx, tc)
		})
		go terminals.run(runCtx)
	}

	runner := taskexec.Runner{
		AllowExec: cfg.AllowExec, AllowRoot: cfg.AllowRoot, Cgroup: cfg.taskCgroupConfig(),
		WorkdirRoot: cfg.TaskWorkRoot, AgentBinary: agentBinary, LinechainTxnDir: linechainDir, LinechainConfigDir: linechainConfigDir, LinechainSidecarPath: linechainSidecarPath,
	}
	// Tasks run on their own goroutine so a script that blocks (a curl to a
	// host the node cannot reach, for its whole timeout) never stops the node
	// from reporting; the loop below only hands leases over and keeps going.
	worker := newTaskWorker(runner, taskResults, linechainManager)
	worker.health = health
	worker.prefetch = cfg.Prefetch
	monitors := newMonitorManager(cfg)
	monitorFlushCtx, stopMonitorFlush := context.WithCancel(context.Background())
	defer stopMonitorFlush()
	go monitors.flushLoop(monitorFlushCtx)
	beat.monitorStats = monitors.results.stats
	// The heartbeat beats on its own from here on, so the work loop below no
	// longer carries it.
	beat.start(runCtx)
	logTailers := newLogTailManager(cfg)
	statsDiscovery := newSingBoxStatsDiscovery()
	var factSched *collect.Scheduler
	if cfg.ReportFacts {
		factSched = buildFactScheduler(runCtx, cfg.NodeID, cfg.DisableCollectors, cfg.CertTargets, false)
	}
	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()
	// From here on SIGTERM (systemd stop) and Ctrl-C end the loop in order, so
	// a task that is still running gets a bounded grace, is killed if it does
	// not finish, and has its result reported. The startup phases above keep
	// the default signal action (immediate exit), as before.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	// wait blocks until the next tick; false means shutdown was requested.
	wait := func() bool {
		health.waiting()
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			return true
		}
	}
	// backoffWait adds the rotation's jittered backoff once every control
	// plane has failed in a row; false means shutdown was requested.
	backoffWait := func(d time.Duration) bool {
		if d <= 0 {
			return true
		}
		health.waiting()
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		}
	}
	// endpointChanged hands a new server or node ID to the parts that hold
	// their own copy of the config, and re-sends hello to a server the agent
	// has just moved to. The trace pipeline captured both at start, so it
	// is stopped and the next reconcile starts it against the new endpoint;
	// the fact scheduler stamps batches with the node ID, so it is rebuilt.
	endpointChanged := func(prevServer, prevNodeID string) {
		if cfg.Server == prevServer && cfg.NodeID == prevNodeID {
			return
		}
		cfg.Prefetch.SetEndpoint(cfg.Server, cfg.NodeID)
		if terminals != nil {
			terminals.setConfig(cfg)
		}
		traceCollector.resetEndpoint(cfg)
		if factSched != nil && cfg.NodeID != prevNodeID {
			factSched = buildFactScheduler(runCtx, cfg.NodeID, cfg.DisableCollectors, cfg.CertTargets, false)
		}
		if cfg.Server != prevServer {
			if err := health.run(stepHello, func() error { return sendHello(cfg) }); err != nil {
				log.Printf("hello to %s failed: %v", cfg.Server, err)
			}
		}
		beat.setConfig(cfg)
		monitors.setConfig(cfg)
		logTailers.setConfig(cfg)
	}
	for {
		health.cycleStart()
		// Recovery reads and rewrites the same journals the running task owns,
		// so it only runs while no task is in flight; the worker's own poll
		// repeats this check before it leases anything.
		if worker.idle() {
			if err := health.run(stepLinechainRecovery, func() error {
				return requireLinechainRecovered(context.Background(), linechainManager, taskResults, cfg.NodeID)
			}); err != nil {
				// The heartbeat keeps beating and carries this reason.
				health.setLinechainBlocked(err)
				log.Printf("linechain recovery blocked cycle: %v", err)
				if !wait() {
					break
				}
				continue
			}
			health.clearLinechainBlocked()
		}
		prevServer, prevNodeID := cfg.Server, cfg.NodeID
		configErr := health.run(stepConfig, func() error {
			agentCfg, err := fetchAgentConfig(cfg)
			configLog.note(err)
			if err != nil {
				return err
			}
			applyAgentConfig(&cfg, agentCfg)
			cfg.Prefetch.SetEndpoint(cfg.Server, cfg.NodeID)
			// The agent update prefetch (design 31, S4); nil from a server
			// that predates it, which leaves everything on disk alone.
			cfg.Prefetch.Update(agentCfg.AgentUpdate)
			monitors.setConfig(cfg)
			logTailers.setConfig(cfg)
			return nil
		})
		// The config fetch is the cycle's probe of the control plane: when it
		// failed for want of a server, the rest of the cycle would only fail
		// the same way, so the agent moves to the next URL and, once every
		// URL has failed in a row, waits a jittered backoff.
		nextServer, extraWait := cfg.planes.afterCycle(configErr, time.Now(), selfcheckControlPlane)
		cfg.Server = nextServer
		endpointChanged(prevServer, prevNodeID)
		if !controlPlaneAnswered(configErr) {
			health.cycleEnd()
			if !backoffWait(extraWait) || !wait() {
				break
			}
			continue
		}
		// The heartbeat carries a freeze by itself; hello says it too.
		if now := cfg.frozen(); now != helloFrozen {
			if err := health.run(stepHello, func() error { return sendHello(cfg) }); err != nil {
				log.Printf("hello to %s failed: %v", cfg.Server, err)
			} else {
				helloFrozen = now
			}
		}
		_ = health.run(stepIPRefresh, func() error {
			refreshIPs(&cfg)
			return nil
		})
		sbCaps.refresh(&cfg)
		beat.setConfig(cfg)
		statsDiscovery.refresh(&cfg)
		_ = health.run(stepUsage, func() error {
			err := reportProxyUsage(cfg)
			if err != nil {
				log.Printf("proxy usage error: %v", err)
			}
			return err
		})
		_ = health.run(stepInventory, func() error {
			err := reportSingBoxInventory(cfg)
			if err != nil {
				log.Printf("singbox discover error: %v", err)
			}
			return err
		})
		_ = health.run(stepTasks, func() error {
			err := worker.poll(cfg)
			if err != nil {
				log.Printf("task poll error: %v", err)
			}
			return err
		})
		_ = health.run(stepMonitors, func() error {
			assigned, err := fetchMonitors(cfg)
			if err != nil {
				log.Printf("monitor poll error: %v", err)
				return err
			}
			monitors.reconcile(assigned)
			return nil
		})
		if !cfg.withholds(model.AgentWithheldLogSources) {
			_ = health.run(stepLogSources, func() error {
				sources, err := fetchLogSources(cfg)
				if err != nil {
					log.Printf("log source poll error: %v", err)
					return err
				}
				logTailers.reconcile(sources)
				return logTailers.refusals()
			})
		}
		if !cfg.withholds(model.AgentWithheldTrace) {
			_ = health.run(stepTrace, func() error {
				traceCollector.reconcile(context.Background(), cfg)
				return nil
			})
		}
		debugf(cfg, "poll cycle complete")
		_ = health.run(stepDebug, func() error {
			err := flushDebugEvents(cfg)
			if err != nil {
				log.Printf("debug event report error: %v", err)
			}
			return err
		})
		_ = health.run(stepGuardReality, func() error {
			reportCtx, cancelReport := context.WithTimeout(context.Background(), guardRealityReportTimeout)
			defer cancelReport()
			err := reportGuardReality(reportCtx, cfg, guardreality.Collect)
			if err != nil {
				log.Printf("guard reality error: %v", err)
			}
			return err
		})
		if factSched != nil {
			factCtx, cancelFacts := context.WithTimeout(context.Background(), factReportTimeout)
			_ = reportHostFacts(factCtx, cfg, factSched)
			cancelFacts()
		}
		health.cycleEnd()
		if !wait() {
			break
		}
	}
	log.Printf("lattice-agent stopping: shutdown signal received")
	_ = sdNotify("STOPPING=1")
	cancelRun()
	worker.shutdown(taskShutdownGrace, taskShutdownReportGrace)
	cfg.Prefetch.Close()
	stopMonitorFlush()
	monitors.drain(monitorResultShutdownGrace)
	cfg.Beacon.Close()
}

var wgRefreshAvailable = wgrefresh.Available // replaced in tests

// startWGRefresh keeps the node's WireGuard peers with DNS endpoints current.
// A node of level private does not run it, because it looks the names up.
func startWGRefresh(ctx context.Context, cfg agentConfig) {
	if cfg.WGReresolveInterval <= 0 || !wgRefreshAvailable(wgrefresh.DefaultInterface) {
		return
	}
	if refresher, err := wgrefresh.New(wgrefresh.DefaultInterface); err == nil {
		log.Printf("wireguard: re-resolving %s peers with DNS endpoints every %s", wgrefresh.DefaultInterface, cfg.WGReresolveInterval)
		go refresher.Loop(ctx, cfg.WGReresolveInterval)
	}
}

var guardManagedSHARe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func writeGuardManagedSHA(ctx context.Context, out io.Writer, collect func(context.Context, guardreality.Source) (string, error)) error {
	sha, err := collect(ctx, guardreality.Source{})
	if err != nil {
		return err
	}
	if !guardManagedSHARe.MatchString(sha) {
		return fmt.Errorf("collector returned invalid managed table SHA")
	}
	_, err = fmt.Fprintln(out, sha)
	return err
}

// monitorManager keeps one goroutine per assigned monitor, each probing on its
// own interval. reconcile is called every poll to start new monitors, stop
// removed ones, and restart any whose definition changed.
type monitorManager struct {
	cfg    agentConfig
	mu     sync.Mutex
	active map[string]monitorEntry
	// results buffers probe outcomes until flushLoop sends them.
	results *monitorResultQueue
}

type monitorEntry struct {
	cancel context.CancelFunc
	spec   model.Monitor
}

func newMonitorManager(cfg agentConfig) *monitorManager {
	return &monitorManager{cfg: cfg, active: map[string]monitorEntry{}, results: newMonitorResultQueue()}
}

func (mm *monitorManager) setConfig(cfg agentConfig) {
	mm.mu.Lock()
	defer mm.mu.Unlock()
	mm.cfg = cfg
}

func (mm *monitorManager) snapshotConfig() agentConfig {
	mm.mu.Lock()
	defer mm.mu.Unlock()
	return mm.cfg
}

func (mm *monitorManager) reconcile(monitors []model.Monitor) {
	mm.mu.Lock()
	defer mm.mu.Unlock()
	desired := make(map[string]model.Monitor, len(monitors))
	for _, m := range monitors {
		desired[m.ID] = m
	}
	for id, entry := range mm.active {
		if d, ok := desired[id]; !ok || monitorChanged(entry.spec, d) {
			entry.cancel()
			delete(mm.active, id)
		}
	}
	for id, m := range desired {
		if _, ok := mm.active[id]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		mm.active[id] = monitorEntry{cancel: cancel, spec: m}
		go mm.run(ctx, m)
	}
}

func (mm *monitorManager) run(ctx context.Context, m model.Monitor) {
	interval := time.Duration(m.IntervalSec) * time.Second
	if interval < time.Second {
		interval = 30 * time.Second
	}
	mm.probe(m)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			mm.probe(m)
		}
	}
}

// monitorChanged reports whether a monitor's probe changed, so its
// goroutine restarts with the new definition. Fields that only the control
// plane reads (name, version, alert policy) do not restart it.
func monitorChanged(a, b model.Monitor) bool {
	return a.Type != b.Type || a.Target != b.Target || a.TargetNode != b.TargetNode ||
		a.IntervalSec != b.IntervalSec || a.TimeoutSec != b.TimeoutSec ||
		a.Packets != b.Packets || a.ExpectStatus != b.ExpectStatus ||
		a.SecretsOrigin != b.SecretsOrigin || !slices.Equal(a.Headers, b.Headers) ||
		a.DNSName != b.DNSName || a.DNSType != b.DNSType || a.DNSExpectRcode != b.DNSExpectRcode ||
		!slices.Equal(a.DNSExpect, b.DNSExpect)
}

// probe runs one probe and queues its result; flushLoop sends it, in a batch
// when the server has the batch route.
func (mm *monitorManager) probe(m model.Monitor) {
	cfg := mm.snapshotConfig()
	ctx, cancel := context.WithTimeout(context.Background(), monitorRunBudget(m)+2*time.Second)
	defer cancel()
	res := runProbe(ctx, cfg.Beacon, m)
	debugf(cfg, "monitor probe complete: monitor=%s success=%v latency_ms=%.1f sent=%d lost=%d reason=%s error=%t", m.ID, res.Success, res.LatencyMs, res.Sent, res.Lost, res.Reason, res.Error != "")
	mm.results.push(res)
}

// runProbe runs one check: beacon checks through the node's beacon client,
// every other kind through the prober.
func runProbe(ctx context.Context, node *beacon.Node, m model.Monitor) model.MonitorResult {
	if m.Type == model.MonitorTypeBeacon && node != nil {
		return node.Probe(ctx, m)
	}
	return prober.Probe(ctx, m)
}

func monitorRunBudget(m model.Monitor) time.Duration {
	if m.Type == model.MonitorTypeBeacon {
		return beacon.RunBudget(m)
	}
	return prober.RunBudget(m)
}

func fetchMonitors(cfg agentConfig) ([]model.Monitor, error) {
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/agent/monitors?node_id=%s", cfg.Server, cfg.NodeID), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, agentHTTPError(resp, "fetch monitors")
	}
	var monitors []model.Monitor
	if err := json.NewDecoder(resp.Body).Decode(&monitors); err != nil {
		return nil, err
	}
	debugf(cfg, "monitor assignments fetched: count=%d", len(monitors))
	return monitors, nil
}

// configFetchLog writes a failed config fetch to the log once, and its
// recovery once. An agent without its config still beats, so the log is where
// the node itself says that it takes no work.
type configFetchLog struct{ failing bool }

func (l *configFetchLog) note(err error) {
	failing := err != nil
	if failing == l.failing {
		return
	}
	l.failing = failing
	if failing {
		log.Printf("agent config fetch failed, keeping the settings in use until it works: %s", boundedLoopError(err))
	} else {
		log.Printf("agent config fetch works again")
	}
}

func fetchAgentConfig(cfg agentConfig) (model.AgentConfig, error) {
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/agent/config?node_id=%s", cfg.Server, url.QueryEscape(cfg.NodeID)), nil)
	if err != nil {
		return model.AgentConfig{}, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return model.AgentConfig{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return model.AgentConfig{}, agentHTTPError(resp, "fetch agent config")
	}
	var out model.AgentConfig
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return model.AgentConfig{}, err
	}
	return out, nil
}

// newPrefetcher builds the agent update prefetcher from the agent's own
// enrollment. The executable is read the way the update script reads it,
// readlink of the agent's /proc/<pid>/exe, because the script keeps its
// download beside that path; where /proc is missing the path is empty and
// prefetch refuses rather than guess.
func newPrefetcher(cfg agentConfig, onChange func()) *prefetch.Prefetcher {
	executable, _ := os.Readlink("/proc/self/exe")
	root := os.Geteuid() == 0
	return prefetch.New(prefetch.Options{
		Server: cfg.Server, NodeID: cfg.NodeID, Token: cfg.Token,
		Executable:   executable,
		AgentVersion: version,
		Veto:         cfg.NoPrefetch,
		Root:         root,
		// The task runner refuses every task without -allow-exec, and every
		// task of a root agent without -allow-root-exec; -no-exec has
		// already cleared AllowExec.
		CanRunUpdate: cfg.AllowExec && (!root || cfg.AllowRoot),
		OnChange:     onChange,
		Logf:         log.Printf,
	})
}

func applyAgentConfig(cfg *agentConfig, remote model.AgentConfig) {
	remote = cfg.allowedAgentConfig(remote)
	oldDebug := cfg.Debug
	oldCollect := cfg.DebugCollect
	oldMaxLine := cfg.DebugMaxLineBytes
	oldMaxBatch := cfg.DebugMaxBatchLines

	cfg.ServerDebug = remote.Debug.Enabled
	cfg.DebugCollect = remote.Debug.Enabled && remote.Debug.Collect
	cfg.Debug = cfg.LocalDebug || cfg.ServerDebug
	cfg.DebugMaxLineBytes = remote.Debug.MaxLineBytes
	if cfg.DebugMaxLineBytes <= 0 {
		cfg.DebugMaxLineBytes = defaultDebugMaxLineBytes
	}
	cfg.DebugMaxBatchLines = remote.Debug.MaxBatchLines
	if cfg.DebugMaxBatchLines <= 0 {
		cfg.DebugMaxBatchLines = defaultDebugMaxBatchLines
	}
	if !cfg.DebugCollect && cfg.DebugSink != nil {
		cfg.DebugSink.clear()
	}
	if cfg.Debug != oldDebug || cfg.DebugCollect != oldCollect || cfg.DebugMaxLineBytes != oldMaxLine || cfg.DebugMaxBatchLines != oldMaxBatch {
		log.Printf("lattice-agent debug policy updated: local=%v server=%v collect=%v max_line_bytes=%d max_batch_lines=%d",
			cfg.LocalDebug, cfg.ServerDebug, cfg.DebugCollect, cfg.DebugMaxLineBytes, cfg.DebugMaxBatchLines)
	}

	// Phase 3 rollout lever: a server-pushed per-node transport override takes
	// effect for terminal sessions opened after this poll. Empty clears it (the
	// startup -terminal-transport value wins). Logged on change so a canary flip
	// is visible in the agent log.
	override := strings.ToLower(strings.TrimSpace(remote.TerminalTransport))
	oldEffective := effectiveTerminalTransport(cfg.TerminalTransport)
	setTerminalTransportOverride(override)
	if newEffective := effectiveTerminalTransport(cfg.TerminalTransport); newEffective != oldEffective {
		log.Printf("lattice-agent terminal transport updated: effective=%s (server override=%q, startup=%s)",
			newEffective, override, cfg.TerminalTransport)
	}
	if identity := strings.TrimSpace(remote.LatticeIdentityUUID); identity != "" && identity != cfg.LatticeIdentityUUID {
		cfg.LatticeIdentityUUID = identity
		log.Printf("lattice-agent identity updated: lattice_identity_uuid=%s", identity)
	}
	adoptCanonicalNodeID(cfg, remote.CanonicalNodeID)
	if cfg.planes != nil {
		cfg.planes.applyPushed(remote.FallbackServers)
	}

	applyIPConfigOverride(cfg, remote.IPConfig)

	// The beacon's path keys go straight to the node beacon, which holds
	// them in memory only and wipes the decoded copies; they are never kept
	// in agentConfig, which debug lines read.
	if cfg.Beacon != nil {
		cfg.Beacon.Apply(remote.Beacon)
	}
}

// applyIPConfigOverride lets a server-pushed NodeIPConfig take precedence over
// the agent's startup IP flags. A nil config or empty Mode clears the override,
// reverting to the launch-time flags. On any change it resets the public-probe
// throttle so the new setting takes effect on the next refreshIPs, and logs the
// transition so a server-side flip is visible in the agent log.
func applyIPConfigOverride(cfg *agentConfig, ipc *model.NodeIPConfig) {
	oldMode, oldResolvers := cfg.IPMode, cfg.IPResolvers
	oldV4, oldV6 := cfg.staticPublicIP, cfg.staticPublicIPv6
	oldScript := cfg.ipScript
	if ipc != nil && strings.TrimSpace(ipc.Mode) != "" {
		cfg.IPMode = strings.ToLower(strings.TrimSpace(ipc.Mode))
		cfg.staticPublicIP = strings.TrimSpace(ipc.StaticIPv4)
		cfg.staticPublicIPv6 = strings.TrimSpace(ipc.StaticIPv6)
		cfg.IPResolvers = strings.Join(ipc.Resolvers, ",")
		cfg.ipScript = ipc.Script
	} else {
		cfg.IPMode = cfg.startupIPMode
		cfg.staticPublicIP = cfg.startupStaticPubV4
		cfg.staticPublicIPv6 = cfg.startupStaticPubV6
		cfg.IPResolvers = cfg.startupIPResolvers
		cfg.ipScript = cfg.startupIPScript
	}
	if cfg.IPMode != oldMode || cfg.IPResolvers != oldResolvers ||
		cfg.staticPublicIP != oldV4 || cfg.staticPublicIPv6 != oldV6 ||
		cfg.ipScript != oldScript {
		lastPublicProbe = time.Time{} // re-probe promptly on the next refreshIPs
		log.Printf("lattice-agent IP config updated: mode=%s static_v4=%q static_v6=%q resolvers=%q script=%v (server override=%v)",
			cfg.IPMode, cfg.staticPublicIP, cfg.staticPublicIPv6, cfg.IPResolvers,
			strings.TrimSpace(cfg.ipScript) != "",
			ipc != nil && strings.TrimSpace(ipc.Mode) != "")
	}
}

func (cfg agentConfig) taskCgroupConfig() taskexec.CgroupConfig {
	return taskexec.CgroupConfig{
		Root:      cfg.TaskCgroupRoot,
		MemoryMax: cfg.TaskCgroupMemoryMax,
		PidsMax:   cfg.TaskCgroupPidsMax,
		CPUMax:    cfg.TaskCgroupCPUMax,
	}
}

func (cfg agentConfig) taskSandboxOptions() taskexec.SandboxOptions {
	return taskexec.SandboxOptions{
		Cgroup:      cfg.taskCgroupConfig(),
		WorkdirRoot: cfg.TaskWorkRoot,
	}
}

// envVeto reads a node veto from the environment. It fails closed: any
// value but empty, 0, false, no or off, in any case, sets the veto, so a
// typo such as LATTICE_NO_BEACON=yes cannot leave a port open.
func envVeto(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}

// probeFacts is probe_methods and probe_refusals: the prober's kinds as
// the host allows them, and beacon, whose client needs nothing from the
// host and runs under -no-beacon too.
func probeFacts() ([]string, map[string]string) {
	methods, refusals := prober.Facts()
	methods = append(methods, model.MonitorTypeBeacon)
	slices.Sort(methods)
	return slices.Compact(methods), refusals
}

// beaconFacts is the "beacon" key of hello and heartbeat bodies (design 29
// D12).
func (cfg agentConfig) beaconFacts() model.BeaconFacts {
	if cfg.Beacon == nil {
		return beacon.IdleFacts(cfg.NoBeacon)
	}
	return cfg.Beacon.Facts()
}

// helloPayload builds the hello body. probe_methods and probe_refusals
// (design 29 D11) say which monitor kinds this host lets the agent run;
// beacon (D12) is the state of the beacon responder.
func sendHello(cfg agentConfig) error {
	return postAgentJSON(cfg, "/api/agent/hello", helloPayload(cfg), nil)
}

func helloPayload(cfg agentConfig) map[string]any {
	if cfg.Level == model.AgentLevelPrivate {
		return privatePayload(cfg)
	}
	probeMethods, probeRefusals := probeFacts()
	payload := map[string]any{
		"version":              version,
		"compatibility":        compatibilityPayload(),
		"capabilities":         payloadCapabilities(cfg),
		"probe_methods":        probeMethods,
		"probe_refusals":       probeRefusals,
		"beacon":               cfg.beaconFacts(),
		"public_ip":            cfg.PublicIP,
		"public_ipv6":          cfg.PublicIPv6,
		"internal_ip":          cfg.InternalIP,
		"internal_ipv6":        cfg.InternalIPv6,
		"wireguard_ip":         cfg.WireGuardIP,
		"wireguard_public_key": cfg.WGPublicKey,
		"wireguard_endpoint":   cfg.WGEndpoint,
		"wireguard_port":       cfg.WGPort,
		"host_facts":           hostfacts.Collect(),
	}
	addSealPublicKey(payload, cfg)
	addLevelReport(payload, cfg)
	return payload
}

// addSealPublicKey puts "seal_public_key" on hello and heartbeat bodies
// while the node has a seal key. Older servers decode leniently and ignore
// it.
func addSealPublicKey(payload map[string]any, cfg agentConfig) {
	if cfg.SealPublicKey != "" {
		payload["seal_public_key"] = cfg.SealPublicKey
	}
}

func reportMetrics(cfg agentConfig) error {
	return postAgentJSON(cfg, "/api/agent/metrics", metricsPayload(cfg), nil)
}

// metricsPayload builds one heartbeat body; the heartbeat goroutine adds
// loop_health to it.
func metricsPayload(cfg agentConfig) map[string]any {
	if cfg.Level == model.AgentLevelPrivate {
		return privatePayload(cfg)
	}
	m := metrics.Collect()
	facts := hostfacts.Collect()
	sandbox := taskexec.SandboxProfileWithOptions(cfg.AllowExec, cfg.AllowRoot, os.Geteuid(), cfg.taskSandboxOptions())
	probeMethods, probeRefusals := probeFacts()
	debugf(cfg, "metrics collected: cpu=%.1f load1=%.2f memory=%d/%d disk=%d/%d uptime=%d cpu_cores=%d cpu_model=%q", m.CPUPercent, m.Load1, m.MemoryUsed, m.MemoryTotal, m.DiskUsed, m.DiskTotal, m.UptimeSeconds, facts.CPUCores, facts.CPUModel)
	payload := map[string]any{
		"version":        version,
		"compatibility":  compatibilityPayload(),
		"capabilities":   payloadCapabilities(cfg),
		"probe_methods":  probeMethods,
		"probe_refusals": probeRefusals,
		"beacon":         cfg.beaconFacts(),
		"agent_runtime": agentRuntimePayload{
			AllowExec:             cfg.AllowExec,
			AllowRootExec:         cfg.AllowRoot,
			NoExec:                cfg.NoExec,
			AllowTerminal:         cfg.AllowTerminal,
			TerminalTransport:     effectiveTerminalTransport(cfg.TerminalTransport),
			TaskSandbox:           sandbox.Level,
			TaskSandboxFeatures:   sandbox.Features,
			TaskSandboxWarning:    sandbox.Warning,
			SSHAlerts:             cfg.SSHAlerts,
			SingBoxDiscover:       cfg.SingBoxDiscover,
			SingBoxBin:            cfg.SingBoxBin,
			ProxyUsageFile:        cfg.ProxyUsageFile,
			ProxyUsageURL:         cfg.ProxyUsageURL,
			ProxyUsageXrayAPI:     cfg.ProxyUsageXrayAPI,
			ProxyUsageXrayBin:     cfg.ProxyUsageXrayBin,
			ProxyUsageXrayPattern: cfg.ProxyUsageXrayPattern,
			SingBoxStatsAPI:       cfg.SingBoxStatsAPI,
			ReportedAt:            time.Now().UTC(),
		},
		"public_ip":     cfg.PublicIP,
		"public_ipv6":   cfg.PublicIPv6,
		"internal_ip":   cfg.InternalIP,
		"internal_ipv6": cfg.InternalIPv6,
		"wireguard_ip":  cfg.WireGuardIP,
		"metrics":       m,
		"host_facts":    facts,
	}
	// "prefetch" rides the beat only while the server names a file, so the
	// operator sees the progress beside the approval. Older servers decode
	// the beat leniently and ignore it.
	if cfg.Prefetch != nil {
		if f := cfg.Prefetch.Facts(); f != nil {
			payload["prefetch"] = f
		}
	}
	addSealPublicKey(payload, cfg)
	addLevelReport(payload, cfg)
	return payload
}

type guardRealityCollector func(context.Context, guardreality.Source, string) (model.GuardNodeReality, error)

func reportGuardReality(ctx context.Context, cfg agentConfig, collect guardRealityCollector) error {
	if !cfg.ReportGuardReality {
		return nil
	}
	reality, err := collect(ctx, guardreality.Source{SSHD: reportSSHDFacts}, cfg.NodeID)
	if err != nil {
		return fmt.Errorf("collect guard reality: %w", err)
	}
	if err := postAgentJSONContext(ctx, cfg, "/api/agent/guard-reality", map[string]any{
		"reality": reality,
	}, nil); err != nil {
		return fmt.Errorf("report guard reality: %w", err)
	}
	return nil
}

// lastPublicProbe throttles outbound IP-echo requests so the agent does not hit
// resolvers on every metrics tick.
var lastPublicProbe time.Time

// refreshIPs updates the effective public IPs (per -ip-mode) and the internal
// LAN IPs on cfg. Internal IPs are refreshed every call (local, cheap); public
// resolver probes are throttled to ~2 minutes and keep their last good value.
func refreshIPs(cfg *agentConfig) {
	cfg.InternalIP, cfg.InternalIPv6 = ipdiscover.InternalIPs()
	mode := strings.ToLower(strings.TrimSpace(cfg.IPMode))
	if mode == "static" {
		cfg.PublicIP, cfg.PublicIPv6 = cfg.staticPublicIP, cfg.staticPublicIPv6
		return
	}
	if mode == "script" && cfg.frozen() {
		return // keeps the last addresses; the first refresh after the freeze runs it
	}
	if !lastPublicProbe.IsZero() && time.Since(lastPublicProbe) < 2*time.Minute {
		return
	}
	lastPublicProbe = time.Now()
	if mode == "script" {
		v4, v6, err := runIPDiscoveryScript(cfg)
		if err != nil {
			log.Printf("lattice-agent IP script discovery failed: %v", err)
			return
		}
		cfg.PublicIP, cfg.PublicIPv6 = v4, v6
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	probeV4 := ipdiscover.PublicIP(ctx, resolverList(cfg.IPResolvers, true), true)
	probeV6 := ipdiscover.PublicIP(ctx, resolverList(cfg.IPResolvers, false), false)
	if mode == "resolver" {
		cfg.PublicIP, cfg.PublicIPv6 = probeV4, probeV6
		return
	}
	// "auto" (default): a static override wins; otherwise use the resolver result.
	cfg.PublicIP = firstNonEmpty(cfg.staticPublicIP, probeV4)
	cfg.PublicIPv6 = firstNonEmpty(cfg.staticPublicIPv6, probeV6)
}

func runIPDiscoveryScript(cfg *agentConfig) (string, string, error) {
	script := strings.TrimSpace(cfg.ipScript)
	if script == "" {
		return "", "", fmt.Errorf("script mode has no script configured")
	}
	result := taskexec.Runner{
		AllowExec:   cfg.AllowExec && !cfg.NoExec,
		AllowRoot:   cfg.AllowRoot,
		Cgroup:      cfg.taskCgroupConfig(),
		WorkdirRoot: cfg.TaskWorkRoot,
	}.Run(model.Task{
		ID:          "ip-discovery",
		Interpreter: ipDiscoveryInterpreter(script),
		Script:      script,
		TimeoutSec:  8,
		OutputLimit: 4096,
	})
	if result.ExitCode != 0 || result.Error != "" {
		msg := strings.TrimSpace(result.Error)
		if msg == "" {
			msg = strings.TrimSpace(result.Stderr)
		}
		if msg == "" {
			msg = fmt.Sprintf("exit code %d", result.ExitCode)
		}
		return "", "", errors.New(msg)
	}
	v4, v6 := parseIPDiscoveryOutput(result.Stdout)
	if v4 == "" && v6 == "" {
		return "", "", fmt.Errorf("script did not return a public IPv4 or IPv6 address")
	}
	return v4, v6, nil
}

func ipDiscoveryInterpreter(script string) string {
	firstLine, _, _ := strings.Cut(script, "\n")
	if strings.Contains(firstLine, "bash") {
		return "bash"
	}
	return "sh"
}

func parseIPDiscoveryOutput(output string) (string, string) {
	var v4, v6 string
	for _, field := range strings.Fields(output) {
		candidate := strings.Trim(field, " \t\r\n,;")
		ip := net.ParseIP(candidate)
		if !isPublicIP(ip) {
			continue
		}
		if ip.To4() != nil {
			if v4 == "" {
				v4 = ip.String()
			}
		} else if v6 == "" {
			v6 = ip.String()
		}
		if v4 != "" && v6 != "" {
			break
		}
	}
	return v4, v6
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, err := netip.ParseAddr(ip.String())
	if err != nil {
		return false
	}
	if !ip.IsGlobalUnicast() ||
		ip.IsPrivate() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return false
	}
	for _, prefix := range blockedPublicIPPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

var blockedPublicIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func resolverList(custom string, v4 bool) []string {
	if list := splitComma(custom); len(list) > 0 {
		return list
	}
	if v4 {
		return ipdiscover.DefaultResolversV4
	}
	return ipdiscover.DefaultResolversV6
}

func splitComma(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// proxyUsageStatusStatsOff is the collector status for a core whose config
// cannot give per-line usage. The server defines it; the SDK does not.
const proxyUsageStatusStatsOff = "stats_off"

// proxyUsageSourcesConfigured counts the explicitly configured usage sources
// (flag, env, or profile). The address discovered from the sing-box config is
// not one of them: it only fills the gap when this returns zero.
func proxyUsageSourcesConfigured(cfg agentConfig) int {
	configured := 0
	for _, value := range []string{cfg.ProxyUsageFile, cfg.ProxyUsageURL, cfg.ProxyUsageXrayAPI, cfg.SingBoxStatsAPI} {
		if strings.TrimSpace(value) != "" {
			configured++
		}
	}
	return configured
}

// singBoxStatsDiscovery re-reads the on-box sing-box config each interval,
// because the sb manager can toggle stats on or off while the agent runs, and
// remembers the last outcome so each change is logged once rather than every
// interval.
type singBoxStatsDiscovery struct {
	discover      func() (singboxstatsapi.Result, error)
	discoverClash func() (singboxstatsapi.ClashResult, error)
	last          singboxstatsapi.Result
	lastErr       string
	lastClash     string // the last Clash API outcome logged
}

func newSingBoxStatsDiscovery() *singBoxStatsDiscovery {
	// refresh calls discoverClash only right after discover, so both work from
	// one scan of /proc.
	var files []string
	return &singBoxStatsDiscovery{
		discover: func() (singboxstatsapi.Result, error) {
			files = singboxstatsapi.ConfigFiles()
			return singboxstatsapi.Discover(files)
		},
		discoverClash: func() (singboxstatsapi.ClashResult, error) {
			return singboxstatsapi.DiscoverClash(files)
		},
	}
}

// refresh stores the discovered address on cfg, or clears it. Discovery runs
// only when -singbox-discover is on and nothing is configured explicitly, so
// it can neither override an operator's choice nor trip the "configure only
// one" rule.
func (d *singBoxStatsDiscovery) refresh(cfg *agentConfig) {
	cfg.SingBoxStatsAPIDiscovered = ""
	cfg.SingBoxClashDiscovered = singboxstatsapi.ClashResult{}
	if !cfg.SingBoxDiscover || proxyUsageSourcesConfigured(*cfg) > 0 {
		d.last, d.lastErr, d.lastClash = singboxstatsapi.Result{}, "", ""
		return
	}
	result, err := d.discover()
	if err != nil {
		if msg := err.Error(); msg != d.lastErr {
			log.Printf("singbox stats api discovery refused: %v", err)
			d.lastErr = msg
		}
		d.last = singboxstatsapi.Result{}
		return
	}
	d.lastErr = ""
	if result.Addr == "" {
		if d.last.Addr != "" {
			log.Printf("singbox stats api no longer declared in %s", d.last.Path)
		}
		d.last = singboxstatsapi.Result{}
		d.refreshClash(cfg)
		return
	}
	d.lastClash = ""
	if result != d.last {
		log.Printf("singbox stats api discovered at %s from %s", result.Addr, result.Path)
		d.last = result
	}
	cfg.SingBoxStatsAPIDiscovered = result.Addr
}

// refreshClash stores the Clash API fallback on cfg and logs each change once.
func (d *singBoxStatsDiscovery) refreshClash(cfg *agentConfig) {
	clash, err := d.discoverClash()
	outcome := ""
	switch {
	case err != nil:
		outcome = fmt.Sprintf("singbox clash api not used for usage: %v", err)
	case clash.Ambiguous != "":
		outcome = fmt.Sprintf("singbox clash api at %s not used for usage: %s", clash.Addr, clash.Ambiguous)
	case clash.Addr != "":
		outcome = fmt.Sprintf("singbox clash api at %s from %s reports usage for inbound %s", clash.Addr, clash.Path, clash.Inbound)
	case d.lastClash != "":
		log.Printf("singbox clash api no longer declared")
	}
	if outcome != "" && outcome != d.lastClash {
		log.Print(outcome)
	}
	d.lastClash = outcome
	if err == nil {
		cfg.SingBoxClashDiscovered = clash
	}
}

func reportProxyUsage(cfg agentConfig) error {
	hasFile := strings.TrimSpace(cfg.ProxyUsageFile) != ""
	hasURL := strings.TrimSpace(cfg.ProxyUsageURL) != ""
	hasSingBox := strings.TrimSpace(cfg.SingBoxStatsAPI) != ""
	hasClash := false
	singBoxAPI := cfg.SingBoxStatsAPI
	configured := proxyUsageSourcesConfigured(cfg)
	if configured == 0 {
		singBoxAPI = strings.TrimSpace(cfg.SingBoxStatsAPIDiscovered)
		hasSingBox = singBoxAPI != ""
		hasClash = !hasSingBox && cfg.SingBoxClashDiscovered.Addr != ""
		if !hasSingBox && !hasClash {
			return nil
		}
	}
	if configured > 1 {
		return fmt.Errorf("configure only one of proxy-usage-file, proxy-usage-url, proxy-usage-xray-api, or singbox-stats-api")
	}
	var (
		snapshot model.ProxyUsageSnapshot
		err      error
		source   string
	)
	switch {
	case hasFile:
		source = "file"
		snapshot, err = proxyusage.LoadFile(cfg.ProxyUsageFile, cfg.NodeID)
	case hasURL:
		source = "http"
		snapshot, err = proxyusage.LoadHTTP(context.Background(), proxyusage.HTTPSource{
			URL:     cfg.ProxyUsageURL,
			Secret:  cfg.ProxyUsageSecret,
			Timeout: cfg.ProxyUsageTimeout,
		}, cfg.NodeID)
	case hasSingBox:
		source = "singbox-stats"
		snapshot, err = proxyusage.LoadSingBoxStats(context.Background(), proxyusage.SingBoxStatsSource{
			APIAddr: singBoxAPI,
			Timeout: cfg.ProxyUsageTimeout,
		}, cfg.NodeID)
	case hasClash:
		source = "singbox-clash"
		clash := cfg.SingBoxClashDiscovered
		if clash.Ambiguous != "" {
			// A configuration state rather than a fault, so it is reported as
			// one; the server keeps the reason next to the node.
			return reportProxyUsageCollectorHealth(cfg, source, proxyUsageStatusStatsOff, errors.New(clash.Ambiguous))
		}
		snapshot, err = proxyusage.LoadClashTotals(context.Background(), proxyusage.ClashTotalsSource{
			APIAddr: clash.Addr,
			Secret:  clash.Secret,
			Inbound: clash.Inbound,
			Timeout: cfg.ProxyUsageTimeout,
		}, cfg.NodeID)
	default:
		source = "xray-cli"
		snapshot, err = proxyusage.LoadXrayCLI(context.Background(), proxyusage.XrayCLISource{
			Binary:  cfg.ProxyUsageXrayBin,
			APIAddr: cfg.ProxyUsageXrayAPI,
			Pattern: cfg.ProxyUsageXrayPattern,
			Timeout: cfg.ProxyUsageTimeout,
		}, cfg.NodeID)
	}
	if err != nil {
		if postErr := reportProxyUsageCollectorHealth(cfg, source, model.ProxyUsageCollectorStatusError, err); postErr != nil {
			return fmt.Errorf("%w; collector health report failed: %v", err, postErr)
		}
		return err
	}
	checkedAt := time.Now().UTC()
	snapshot.CollectorSource = source
	snapshot.CollectorStatus = model.ProxyUsageCollectorStatusOK
	snapshot.CollectorCheckedAt = checkedAt
	return postAgentJSON(cfg, "/api/agent/proxy-usage", map[string]any{
		"snapshot": snapshot,
	}, nil)
}

func reportProxyUsageCollectorHealth(cfg agentConfig, source, status string, cause error) error {
	now := time.Now().UTC()
	snapshot := model.ProxyUsageSnapshot{
		NodeID:             cfg.NodeID,
		At:                 now,
		CollectorSource:    source,
		CollectorStatus:    status,
		CollectorCheckedAt: now,
	}
	if cause != nil {
		snapshot.CollectorError = boundedProxyUsageError(cause)
	}
	return postAgentJSON(cfg, "/api/agent/proxy-usage", map[string]any{
		"snapshot": snapshot,
	}, nil)
}

// reportSingBoxInventory runs read-only on-box sing-box discovery (`sb --json
// list`) and reports the result so the control plane can see proxies that exist
// on the machine but are managed out-of-band (the adoption bridge). Opt-in via
// -singbox-discover; a discovery failure is reported as a status=error inventory
// (so the dashboard shows the failure) and also returned for logging.
func reportSingBoxInventory(cfg agentConfig) error {
	if !cfg.SingBoxDiscover {
		return nil
	}
	inv, derr := singboxdiscover.Discover(context.Background(), singboxdiscover.Source{
		Binary:   cfg.SingBoxBin,
		Addr:     cfg.PublicIP,
		MetaPath: cfg.SingBoxMeta,
	}, cfg.NodeID)
	// Service liveness rides the same report (design-19): discovery says what
	// the config declares, the probe says what the machine is doing, and the
	// server needs both in one atomic snapshot to tell "configured" from
	// "running". Probe failures land in Runtime.ProbeError, never abort.
	runtime, bound := singboxlive.Collect(context.Background(), singboxlive.Source{
		Runner: guardreality.RunBoundedCommand,
	})
	inv.Runtime = &runtime
	if bound.Known {
		for i := range inv.Nodes {
			port, perr := strconv.Atoi(strings.TrimSpace(inv.Nodes[i].Port))
			if perr != nil || port <= 0 {
				continue
			}
			isBound := false
			if proc, ok := bound.Ports[port]; ok {
				isBound = true
				inv.Nodes[i].PortBoundBy = proc
			}
			inv.Nodes[i].PortBound = &isBound
		}
	}
	// Always post what we have (ok list OR error status); the post error, if any,
	// is combined with any discovery error for the caller's log.
	postErr := postAgentJSON(cfg, "/api/agent/singbox-inventory", map[string]any{
		"inventory": inv,
	}, nil)
	switch {
	case derr != nil && postErr != nil:
		return fmt.Errorf("%w; report failed: %v", derr, postErr)
	case derr != nil:
		return derr
	default:
		return postErr
	}
}

func boundedProxyUsageError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	msg = strings.Map(func(r rune) rune {
		if r < 32 && r != '\t' {
			return -1
		}
		return r
	}, msg)
	const maxRunes = 512
	runes := []rune(msg)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return string(runes)
}

func validateProxyUsageConfig(cfg agentConfig) error {
	hasURL := strings.TrimSpace(cfg.ProxyUsageURL) != ""
	hasXray := strings.TrimSpace(cfg.ProxyUsageXrayAPI) != ""
	hasSingBox := strings.TrimSpace(cfg.SingBoxStatsAPI) != ""
	hasSecretFile := strings.TrimSpace(cfg.ProxyUsageSecretFile) != ""
	if proxyUsageSourcesConfigured(cfg) > 1 {
		return fmt.Errorf("configure only one of proxy-usage-file, proxy-usage-url, proxy-usage-xray-api, or singbox-stats-api")
	}
	if strings.TrimSpace(cfg.ProxyUsageSecret) != "" && hasSecretFile {
		return fmt.Errorf("configure either proxy-usage-secret or proxy-usage-secret-file, not both")
	}
	if strings.TrimSpace(cfg.ProxyUsageSecret) != "" && !hasURL {
		return fmt.Errorf("proxy-usage-secret requires proxy-usage-url")
	}
	if hasSecretFile && !hasURL {
		return fmt.Errorf("proxy-usage-secret-file requires proxy-usage-url")
	}
	if hasURL {
		if _, err := proxyusage.ValidateLocalHTTPURL(cfg.ProxyUsageURL); err != nil {
			return err
		}
	}
	if cfg.ProxyUsageXrayBin != "" && !hasXray {
		return fmt.Errorf("proxy-usage-xray-bin requires proxy-usage-xray-api")
	}
	if cfg.ProxyUsageXrayPattern != "" && !hasXray {
		return fmt.Errorf("proxy-usage-xray-pattern requires proxy-usage-xray-api")
	}
	if hasXray {
		if err := proxyusage.ValidateXrayCLISource(proxyusage.XrayCLISource{
			Binary:  cfg.ProxyUsageXrayBin,
			APIAddr: cfg.ProxyUsageXrayAPI,
			Pattern: cfg.ProxyUsageXrayPattern,
		}); err != nil {
			return err
		}
	}
	if hasSingBox {
		if err := proxyusage.ValidateSingBoxStatsSource(proxyusage.SingBoxStatsSource{
			APIAddr: cfg.SingBoxStatsAPI,
		}); err != nil {
			return err
		}
	}
	if cfg.ProxyUsageTimeout < 0 {
		return fmt.Errorf("proxy-usage-timeout cannot be negative")
	}
	return nil
}

func resolveProxyUsageSecret(cfg *agentConfig) error {
	file := strings.TrimSpace(cfg.ProxyUsageSecretFile)
	if file == "" {
		return nil
	}
	if strings.TrimSpace(cfg.ProxyUsageSecret) != "" {
		return fmt.Errorf("configure either proxy-usage-secret or proxy-usage-secret-file, not both")
	}
	data, err := os.ReadFile(file) // #nosec G304 -- the agent's own -proxy-usage-secret-file flag
	if err != nil {
		return err
	}
	if len(data) > 4096 {
		return fmt.Errorf("proxy usage secret file exceeds 4096 bytes")
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return fmt.Errorf("proxy usage secret file is empty")
	}
	cfg.ProxyUsageSecret = secret
	cfg.ProxyUsageSecretFile = ""
	return nil
}

type taskRunner interface {
	Run(model.Task) model.TaskResult
}

type taskResultOutbox interface {
	Begin(model.Task) (bool, error)
	Complete(model.TaskResult) (bool, error)
	ConfirmDurability() error
	RecoverInterrupted(string) error
	Pending() ([]taskoutbox.Entry, error)
	Remove(taskoutbox.Entry) error
}

type taskResultOutboxSnapshot interface {
	Snapshot() ([]taskoutbox.Entry, error)
}

type leasedAgentTask struct {
	model.Task
	DurableResult   bool   `json:"durable_result"`
	DurableProtocol string `json:"durable_protocol,omitempty"`
}

// runTasks is one complete synchronous task cycle: poll, then execute the
// leased batch in order. The agent's main loop no longer calls it (the
// taskWorker splits the two halves across goroutines); it remains the single
// place that states the whole cycle and is what the cycle tests drive.
func runTasks(cfg agentConfig, runner taskRunner, outbox taskResultOutbox, managers ...*linechain.Manager) error {
	var manager *linechain.Manager
	if len(managers) > 0 {
		manager = managers[0]
	}
	tasks, err := pollTasks(cfg, outbox, manager)
	if err != nil {
		return err
	}
	return executeTasks(context.Background(), cfg, runner, outbox, manager, tasks, nil)
}

// pollTasks is the poll-side half of a task cycle: it finishes any pending
// recovery, uploads results still in the outbox, and asks the server for a
// lease batch, unless the node takes no tasks or is frozen. It executes
// nothing. It touches the outbox, so the caller must guarantee no task is
// running at the same time.
func pollTasks(cfg agentConfig, outbox taskResultOutbox, manager *linechain.Manager) ([]leasedAgentTask, error) {
	if manager != nil {
		if err := requireLinechainRecovered(context.Background(), manager, outbox, cfg.NodeID); err != nil {
			return nil, err
		}
	}
	if err := outbox.RecoverInterrupted(cfg.NodeID); err != nil {
		return nil, fmt.Errorf("recover interrupted task results: %w", err)
	}
	if err := flushTaskResults(cfg, outbox); err != nil {
		return nil, err
	}
	if cfg.withholds(model.AgentWithheldTasks) || cfg.frozen() {
		return nil, nil
	}
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/agent/tasks?node_id=%s", cfg.Server, cfg.NodeID), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set(agentCapabilitiesHeader, strings.Join(capabilitiesFor(cfg.LinechainReady), ","))
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, agentHTTPError(resp, "fetch tasks")
	}
	var tasks []leasedAgentTask
	if err := json.NewDecoder(resp.Body).Decode(&tasks); err != nil {
		return nil, err
	}
	debugf(cfg, "tasks fetched: count=%d", len(tasks))
	return tasks, nil
}

// executeTasks runs one leased batch in lease order, one task at a time, and
// stops at the first error exactly as the old inline loop did. Once stop is
// closed (agent shutdown) or the node is frozen it does not start another task;
// leases it never started expire on the server and are redelivered, the same as
// if the process had died between them. A nil stop never fires.
func executeTasks(ctx context.Context, cfg agentConfig, runner taskRunner, outbox taskResultOutbox, manager *linechain.Manager, tasks []leasedAgentTask, stop <-chan struct{}) error {
	for i, leased := range tasks {
		select {
		case <-stop:
			log.Printf("task poll: leaving %d leased task(s) to expire: agent shutting down", len(tasks)-i)
			return nil
		default:
		}
		if cfg.frozen() {
			log.Printf("task poll: leaving %d leased task(s) to expire: %v", len(tasks)-i, errNodeFrozen)
			return nil
		}
		if err := executeTask(ctx, cfg, runner, outbox, manager, leased); err != nil {
			return err
		}
	}
	return nil
}

// executeTask runs one leased task with the journal discipline that gives the
// at-most-once guarantee: a durable task is journaled immediately before it
// runs, its result is journaled before upload, and an exact redelivery of an
// already journaled lease is a no-op. ctx bounds the run itself; cancelling it
// kills the task's process group and the failed result is still reported.
func executeTask(ctx context.Context, cfg agentConfig, runner taskRunner, outbox taskResultOutbox, manager *linechain.Manager, leased leasedAgentTask) error {
	task := leased.Task
	if err := validateDurablePair(leased, manager, cfg.LinechainReady); err != nil {
		return err
	}
	if leased.DurableProtocol != "" && leased.DurableProtocol != "linechain-e3-v2" && leased.DurableProtocol != "netguard-v1" {
		return fmt.Errorf("unsupported durable protocol %q", leased.DurableProtocol)
	}
	if !leased.DurableResult {
		debugf(cfg, "task start without durable-result protocol: id=%s interpreter=%s timeout=%ds", task.ID, task.Interpreter, task.TimeoutSec)
		result, err := runTask(ctx, runner, task, false)
		if err != nil {
			return err
		}
		result.NodeID = cfg.NodeID
		if result.FinishedAt.IsZero() {
			result.FinishedAt = time.Now().UTC()
		}
		if err := postAgentJSON(cfg, "/api/agent/task-result", map[string]any{"result": result}, nil); err != nil {
			return fmt.Errorf("post task result %s: %w", task.ID, err)
		}
		return nil
	}
	var committed bool
	var err error
	if typed, ok := outbox.(interface {
		BeginWithProtocol(model.Task, string) (bool, error)
	}); ok {
		committed, err = typed.BeginWithProtocol(task, leased.DurableProtocol)
	} else {
		committed, err = outbox.Begin(task)
	}
	if err != nil {
		journalErr := fmt.Errorf("journal task lease %s before execution: %w", task.ID, err)
		if committed {
			// The lease journal is visible but its directory durability is
			// uncertain. Do not post a different direct result: the next poll
			// will recover this exact journal as an unknown outcome.
			return journalErr
		}
		// No host code ran, so it is safe to make one best-effort terminal
		// report even though durable retry storage is unavailable. This avoids
		// silently stranding the server lease while preserving the fail-closed
		// rule that an unjournaled task is never executed.
		failure := model.TaskResult{
			TaskID: task.ID, LeaseID: task.LeaseID, NodeID: cfg.NodeID, ExitCode: -1,
			Error:      "task was not executed because its durable lease journal could not be written",
			FinishedAt: time.Now().UTC(),
		}
		if postErr := postAgentJSON(cfg, "/api/agent/task-result", map[string]any{"result": failure}, nil); postErr != nil {
			return fmt.Errorf("%v; report unexecuted task: %w", journalErr, postErr)
		}
		return journalErr
	}
	if !committed {
		// The server intentionally redelivers an unacknowledged lease when a
		// prior task-poll response may have been lost. An exact existing journal
		// is the execution authority, so the duplicate response is a no-op.
		debugf(cfg, "task lease already journaled: id=%s", task.ID)
		return nil
	}
	debugf(cfg, "task start: id=%s interpreter=%s timeout=%ds", task.ID, task.Interpreter, task.TimeoutSec)
	result, err := runTask(ctx, runner, task, isLinechainTask(leased))
	if err != nil {
		return err
	}
	result.NodeID = cfg.NodeID
	if manager != nil && isLinechainTask(leased) {
		result, err = manager.ResolveAfterRun(context.Background(), task, result)
		if err != nil {
			return fmt.Errorf("resolve linechain task %s: %w", task.ID, err)
		}
	}
	debugf(cfg, "task complete: id=%s exit_code=%d error=%t", task.ID, result.ExitCode, result.Error != "")
	completed, completeErr := outbox.Complete(result)
	if completeErr != nil {
		journalErr := fmt.Errorf("journal task result %s before upload: %w", task.ID, completeErr)
		if completed {
			// Rename published the exact result even though directory durability
			// was uncertain. Confirm the local transition before allowing the
			// server to commit the result; otherwise a crash could expose the old
			// leased journal and synthesize a conflicting unknown-outcome result.
			if confirmErr := outbox.ConfirmDurability(); confirmErr != nil {
				return fmt.Errorf("%v; confirm published task result: %w", journalErr, confirmErr)
			}
			if manager != nil && isLinechainTask(leased) {
				if cleanupErr := manager.Cleanup(task.ID, task.LeaseID); cleanupErr != nil {
					if uploadErr := flushTaskResultsRetain(cfg, outbox, true); uploadErr != nil {
						return fmt.Errorf("%v; cleanup confirmed linechain task: %v; upload stable result: %w", journalErr, cleanupErr, uploadErr)
					}
					return fmt.Errorf("%v; cleanup confirmed linechain task: %w; result remains replayable", journalErr, cleanupErr)
				}
			}
			if flushErr := flushTaskResults(cfg, outbox); flushErr != nil {
				return fmt.Errorf("%v; upload confirmed task result: %w", journalErr, flushErr)
			}
		}
		return journalErr
	}
	if manager != nil && isLinechainTask(leased) {
		if err := manager.Cleanup(task.ID, task.LeaseID); err != nil {
			if uploadErr := flushTaskResultsRetain(cfg, outbox, true); uploadErr != nil {
				return fmt.Errorf("cleanup linechain task %s: %v; upload stable result: %w", task.ID, err, uploadErr)
			}
			return fmt.Errorf("cleanup linechain task %s after durable outbox completion; result remains replayable: %w", task.ID, err)
		}
	}
	return flushTaskResults(cfg, outbox)
}

// runTask hands one task to the runner. Runners that take a context (the real
// taskexec.Runner) can be cut short by shutdown; the plain Run form is kept so
// existing fakes and any runner without a context still work. The linechain
// path is chosen from lease metadata, never from script contents.
func runTask(ctx context.Context, runner taskRunner, task model.Task, viaLinechain bool) (model.TaskResult, error) {
	if viaLinechain {
		switch typed := runner.(type) {
		case interface {
			RunLinechainContext(context.Context, model.Task) model.TaskResult
		}:
			return typed.RunLinechainContext(ctx, task), nil
		case interface {
			RunLinechain(model.Task) model.TaskResult
		}:
			return typed.RunLinechain(task), nil
		default:
			return model.TaskResult{}, fmt.Errorf("linechain task runner does not expose trusted E3 execution")
		}
	}
	if typed, ok := runner.(interface {
		RunContext(context.Context, model.Task) model.TaskResult
	}); ok {
		return typed.RunContext(ctx, task), nil
	}
	return runner.Run(task), nil
}

// Shutdown budget for a task that is still running when the agent is told to
// stop: taskShutdownGrace lets it finish on its own, then it is killed and
// taskShutdownReportGrace covers journaling and one result upload (the HTTP
// client timeout is 30s). Together they stay under systemd's default 90s
// TimeoutStopSec, which the installed unit does not override.
const (
	taskShutdownGrace       = 10 * time.Second
	taskShutdownReportGrace = 45 * time.Second
)

// taskWorker runs leased tasks off the poll loop, one at a time in lease
// order, so a task that blocks never stops the node from reporting. The poll
// hands over at most one batch (what one lease response returned) and only
// while the worker is idle, so no lease waits in memory long enough to expire.
// That handoff is also what keeps the outbox single-threaded: the poll touches
// it only while idle, the worker only while busy, and the busy flag's mutex
// orders the two.
type taskWorker struct {
	runner  taskRunner
	outbox  taskResultOutbox
	manager *linechain.Manager
	// health, when set before the first poll, records how long a batch has
	// been in flight for the heartbeat's loop health.
	health *loopHealth
	// prefetch, when set before the first poll, is held while a batch runs:
	// its download stops and its file is closed before any task starts, so
	// an update task is the only writer of the file it continues.
	prefetch taskHolder

	mu   sync.Mutex
	busy bool

	batches  chan taskBatch
	stopping chan struct{}
	done     chan struct{}

	// runCtx is the parent of every task run; shutdown cancels it to kill a
	// task that outlived its grace.
	runCtx     context.Context
	cancelRuns context.CancelFunc
}

// taskHolder is what the worker needs of the prefetcher.
type taskHolder interface {
	Hold()
	Release()
}

// taskBatch is one lease response together with the config it was leased
// under, which is what the sequential loop used for the whole batch too.
type taskBatch struct {
	cfg   agentConfig
	tasks []leasedAgentTask
}

func newTaskWorker(runner taskRunner, outbox taskResultOutbox, manager *linechain.Manager) *taskWorker {
	runCtx, cancelRuns := context.WithCancel(context.Background())
	w := &taskWorker{
		runner: runner, outbox: outbox, manager: manager,
		batches: make(chan taskBatch, 1), stopping: make(chan struct{}), done: make(chan struct{}),
		runCtx: runCtx, cancelRuns: cancelRuns,
	}
	go w.run()
	return w
}

func (w *taskWorker) run() {
	defer close(w.done)
	for batch := range w.batches {
		if w.prefetch != nil {
			w.prefetch.Hold()
		}
		if err := executeTasks(w.runCtx, batch.cfg, w.runner, w.outbox, w.manager, batch.tasks, w.stopping); err != nil {
			log.Printf("task error: %v", err)
		}
		if w.prefetch != nil {
			w.prefetch.Release()
		}
		w.setBusy(false)
	}
}

func (w *taskWorker) setBusy(busy bool) {
	w.mu.Lock()
	w.busy = busy
	w.mu.Unlock()
	if w.health != nil {
		w.health.setTaskBusy(busy)
	}
}

// idle reports whether no batch is in flight. Only the poll goroutine moves
// the worker from idle to busy (in poll), so a true answer holds until that
// goroutine itself hands over a batch.
func (w *taskWorker) idle() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.busy
}

// poll runs the poll-side half of a task cycle and hands any leased batch to
// the worker. While a batch is in flight it does nothing: leasing would leave
// tasks waiting in memory, and recovery or upload would touch the outbox under
// the running task. poll and shutdown must be called from one goroutine.
func (w *taskWorker) poll(cfg agentConfig) error {
	if !w.idle() {
		debugf(cfg, "task poll skipped: task in progress")
		return nil
	}
	tasks, err := pollTasks(cfg, w.outbox, w.manager)
	if err != nil {
		return err
	}
	if len(tasks) == 0 {
		return nil
	}
	w.setBusy(true)
	w.batches <- taskBatch{cfg: cfg, tasks: tasks}
	return nil
}

// shutdown stops the worker. A running task gets grace to finish on its own;
// after that its process group is killed through the run context and the
// worker gets reportGrace to journal and upload the failed result. Leases in
// the batch that never started are dropped and expire on the server. If even
// reportGrace runs out the journal is left as is and the next start recovers
// it as an unknown outcome, which is the crash path and stays correct.
func (w *taskWorker) shutdown(grace, reportGrace time.Duration) {
	close(w.stopping)
	close(w.batches)
	select {
	case <-w.done:
		return
	case <-time.After(grace):
	}
	log.Printf("shutdown: task still running after %s; killing it", grace)
	w.cancelRuns()
	select {
	case <-w.done:
	case <-time.After(reportGrace):
		log.Printf("shutdown: task result not reported within %s; its journal is recovered on the next start", reportGrace)
	}
}

func crossCheckLinechainAuthority(manager *linechain.Manager, outbox taskResultOutbox) error {
	_, err := captureLinechainAuthority(manager, outbox)
	return err
}

func captureLinechainAuthority(manager *linechain.Manager, outbox taskResultOutbox) (map[string]linechain.RecoveryAuthority, error) {
	typed, ok := outbox.(taskResultOutboxSnapshot)
	if !ok {
		return nil, nil
	}
	entries, err := typed.Snapshot()
	if err != nil {
		return nil, err
	}
	refs, err := manager.Snapshot()
	if err != nil {
		return nil, err
	}
	journals := map[string]linechain.JournalRef{}
	for _, ref := range refs {
		journals[ref.TaskID+"\x00"+ref.LeaseID] = ref
	}
	matchedE3 := map[string]struct{}{}
	for _, entry := range entries {
		key := entry.Task.ID + "\x00" + entry.Task.LeaseID
		ref, hasJournal := journals[key]
		if hasJournal && entry.DurableProtocol != "linechain-e3-v2" {
			return nil, fmt.Errorf("linechain journal %s has mismatched outbox protocol", entry.Task.ID)
		}
		if hasJournal && entry.DurableProtocol == "linechain-e3-v2" {
			if ref.TaskScriptSHA != linechainTaskScriptSHA(entry.Task.Script) {
				return nil, fmt.Errorf("linechain journal %s does not match the exact outbox task script", entry.Task.ID)
			}
			artifactSHA, err := linechainArtifactSHAFromTaskScript(entry.Task.Script)
			if err != nil || artifactSHA != ref.ArtifactSHA256 {
				return nil, fmt.Errorf("linechain journal %s does not match the issued artifact in the exact outbox script", entry.Task.ID)
			}
			matchedE3[key] = struct{}{}
		}
		if entry.State == "leased" && entry.DurableProtocol == "linechain-e3-v2" {
			if !hasJournal {
				return nil, fmt.Errorf("leased E3 outbox %s lacks exact linechain journal", entry.Task.ID)
			}
		}
		if entry.State == "completed" && entry.DurableProtocol == "linechain-e3-v2" && hasJournal {
			if !ref.Terminal || entry.Result == nil || ref.Result == nil || !sameTaskResult(*entry.Result, *ref.Result) {
				return nil, fmt.Errorf("completed E3 outbox %s conflicts with linechain terminal result", entry.Task.ID)
			}
		}
	}
	for key := range journals {
		if _, ok := matchedE3[key]; !ok {
			return nil, fmt.Errorf("linechain journal lacks exact leased E3 outbox: %q", key)
		}
	}
	authority := make(map[string]linechain.RecoveryAuthority, len(journals))
	for key, ref := range journals {
		authority[key] = linechain.RecoveryAuthority{TaskScriptSHA: ref.TaskScriptSHA, ArtifactSHA256: ref.ArtifactSHA256, Phase: ref.Phase, ResultSHA256: taskResultPointerSHA(ref.Result), JournalSHA256: ref.JournalSHA256}
	}
	return authority, nil
}

func sameTaskResult(a, b model.TaskResult) bool {
	aBytes, aErr := json.Marshal(a)
	bBytes, bErr := json.Marshal(b)
	return aErr == nil && bErr == nil && bytes.Equal(aBytes, bBytes)
}

func linechainTaskScriptSHA(script string) string {
	sum := sha256.Sum256([]byte(script))
	return hex.EncodeToString(sum[:])
}

func linechainArtifactSHAFromTaskScript(script string) (string, error) {
	const prefix = "# lattice-linechain-e3-v2\nset -eu\n: \"${LATTICE_AGENT_BIN:?}\" \"${LATTICE_LINECHAIN_TXN_DIR:?}\"\nprintf '%s' '"
	const suffix = "' | base64 -d | \"$LATTICE_AGENT_BIN\" -linechain-apply\n"
	if !strings.HasPrefix(script, prefix) || !strings.HasSuffix(script, suffix) {
		return "", fmt.Errorf("linechain task script is not the canonical v2 wrapper")
	}
	encoded := strings.TrimSuffix(strings.TrimPrefix(script, prefix), suffix)
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode linechain task document: %w", err)
	}
	fields, err := decodeUniqueTopLevelFields(raw)
	if err != nil {
		return "", fmt.Errorf("decode linechain task document: %w", err)
	}
	var version int
	var protocol, artifact string
	if err := json.Unmarshal(fields["version"], &version); err != nil || version != 2 {
		return "", fmt.Errorf("linechain task document version is invalid")
	}
	if err := json.Unmarshal(fields["durable_protocol"], &protocol); err != nil || protocol != "linechain-e3-v2" {
		return "", fmt.Errorf("linechain task document protocol is invalid")
	}
	if err := json.Unmarshal(fields["artifact_sha256"], &artifact); err != nil || !guardManagedSHARe.MatchString(artifact) {
		return "", fmt.Errorf("linechain task document artifact is invalid")
	}
	return artifact, nil
}

func decodeUniqueTopLevelFields(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return nil, fmt.Errorf("document must be an object")
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := token.(string)
		if !ok {
			return nil, fmt.Errorf("document field name is invalid")
		}
		if _, exists := fields[name]; exists {
			return nil, fmt.Errorf("duplicate document field %s", name)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		fields[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("unexpected trailing data")
	}
	return fields, nil
}

func taskResultPointerSHA(result *model.TaskResult) string {
	if result == nil {
		return ""
	}
	b, err := json.Marshal(result)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func validateDurablePair(task leasedAgentTask, manager *linechain.Manager, ready bool) error {
	if !task.DurableResult {
		if task.DurableProtocol != "" {
			return fmt.Errorf("non-durable task has protocol %q", task.DurableProtocol)
		}
		return nil
	}
	if task.DurableProtocol != "linechain-e3-v2" && task.DurableProtocol != "netguard-v1" {
		return fmt.Errorf("durable task has unsupported protocol %q", task.DurableProtocol)
	}
	if task.DurableProtocol == "linechain-e3-v2" && (manager == nil || !ready) {
		return fmt.Errorf("linechain task received while durable linechain is unavailable")
	}
	return nil
}

func isLinechainTask(task leasedAgentTask) bool {
	return task.DurableResult && task.DurableProtocol == "linechain-e3-v2"
}

func requireLinechainRecovered(ctx context.Context, manager *linechain.Manager, outbox taskResultOutbox, nodeID string) error {
	authority, err := captureLinechainAuthority(manager, outbox)
	if err != nil {
		return err
	}
	return manager.RequireRecoveredAuthorized(ctx, func(result model.TaskResult) error {
		committed, err := outbox.Complete(result)
		if err == nil {
			return nil
		}
		if committed {
			return outbox.ConfirmDurability()
		}
		// An exact completed outbox may remain after a crash before transaction
		// cleanup. Complete implementations treat that replay idempotently.
		return err
	}, nodeID, authority)
}

func flushTaskResults(cfg agentConfig, outbox taskResultOutbox) error {
	return flushTaskResultsRetain(cfg, outbox, false)
}

func flushTaskResultsRetain(cfg agentConfig, outbox taskResultOutbox, retain bool) error {
	pending, err := outbox.Pending()
	if err != nil {
		return fmt.Errorf("read pending task results: %w", err)
	}
	for _, entry := range pending {
		if entry.Result == nil {
			return fmt.Errorf("pending task result %s is empty", entry.Task.ID)
		}
		if err := postAgentJSON(cfg, "/api/agent/task-result", map[string]any{
			"result": *entry.Result,
		}, nil); err != nil {
			return fmt.Errorf("flush durable task result %s: %w", entry.Task.ID, err)
		}
		// Pending entries predate typed lease metadata; retain only the exact
		// helper namespace marker during cleanup recovery. Live classification is
		// always driven by durable_protocol on the leased response.
		if retain && entry.DurableProtocol == "linechain-e3-v2" {
			continue
		}
		if err := outbox.Remove(entry); err != nil {
			return fmt.Errorf("remove acknowledged task result %s: %w", entry.Task.ID, err)
		}
	}
	return nil
}

func taskResultOutboxDir(cfg agentConfig) (string, error) {
	base := strings.TrimSpace(cfg.TaskOutboxDir)
	if base == "" {
		base = strings.TrimSpace(cfg.LogStateDir)
	}
	if base == "" {
		cacheDir, err := os.UserCacheDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(cacheDir, "lattice-agent")
	}
	nodeHash := sha256.Sum256([]byte(cfg.Server + "\x00" + cfg.NodeID))
	return filepath.Join(base, "task-outbox", fmt.Sprintf("%x", nodeHash[:])), nil
}

func linechainTransactionDir(cfg agentConfig) (string, error) {
	dir := strings.TrimSpace(cfg.LinechainTxnDir)
	if dir == "" {
		base := strings.TrimSpace(cfg.LogStateDir)
		if base == "" {
			cacheDir, err := os.UserCacheDir()
			if err != nil {
				return "", err
			}
			base = filepath.Join(cacheDir, "lattice-agent")
		}
		dir = filepath.Join(base, "linechain-txn")
	}
	dir = filepath.Clean(dir)
	if !filepath.IsAbs(dir) || dir == string(filepath.Separator) {
		return "", fmt.Errorf("linechain transaction directory must be absolute and non-root")
	}
	return dir, nil
}

func postAgentJSON(cfg agentConfig, path string, payload map[string]any, out any) error {
	return postAgentJSONContext(context.Background(), cfg, path, payload, out)
}

func postAgentJSONContext(ctx context.Context, cfg agentConfig, path string, payload map[string]any, out any) error {
	if payload == nil {
		payload = map[string]any{}
	}
	payload["node_id"] = cfg.NodeID
	debugf(cfg, "agent post start: path=%s keys=%s", path, strings.Join(payloadKeys(payload), ","))
	if err := postJSONContext(ctx, cfg.Server+path, cfg.Token, payload, out); err != nil {
		debugf(cfg, "agent post failed: path=%s err=%v", path, err)
		return err
	}
	debugf(cfg, "agent post ok: path=%s", path)
	return nil
}

func payloadKeys(payload map[string]any) []string {
	keys := make([]string, 0, len(payload))
	for key := range payload {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func debugf(cfg agentConfig, format string, args ...any) {
	if !cfg.Debug {
		return
	}
	msg := fmt.Sprintf(format, args...)
	log.Printf("debug: %s", msg)
	if cfg.DebugCollect && cfg.DebugSink != nil {
		cfg.DebugSink.append(msg, cfg.DebugMaxLineBytes)
	}
}

type debugSink struct {
	mu       sync.Mutex
	maxLines int
	lines    []string
}

func newDebugSink(maxLines int) *debugSink {
	if maxLines <= 0 {
		maxLines = debugSinkMaxLines
	}
	return &debugSink{maxLines: maxLines}
}

func (s *debugSink) append(line string, maxBytes int) {
	if s == nil {
		return
	}
	if maxBytes <= 0 {
		maxBytes = defaultDebugMaxLineBytes
	}
	if len(line) > maxBytes {
		line = line[:maxBytes] + "...truncated"
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, line)
	if over := len(s.lines) - s.maxLines; over > 0 {
		s.lines = s.lines[over:]
	}
}

func (s *debugSink) drain(maxLines int) []string {
	if s == nil {
		return nil
	}
	if maxLines <= 0 {
		maxLines = defaultDebugMaxBatchLines
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.lines) == 0 {
		return nil
	}
	n := len(s.lines)
	if n > maxLines {
		n = maxLines
	}
	out := append([]string(nil), s.lines[:n]...)
	s.lines = append([]string(nil), s.lines[n:]...)
	return out
}

func (s *debugSink) prepend(lines []string) {
	if s == nil || len(lines) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	combined := append(append([]string(nil), lines...), s.lines...)
	if over := len(combined) - s.maxLines; over > 0 {
		combined = combined[over:]
	}
	s.lines = combined
}

func (s *debugSink) clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = nil
}

func flushDebugEvents(cfg agentConfig) error {
	if !cfg.DebugCollect || cfg.DebugSink == nil {
		return nil
	}
	lines := cfg.DebugSink.drain(cfg.DebugMaxBatchLines)
	if len(lines) == 0 {
		return nil
	}
	batch := model.AgentDebugBatch{
		NodeID:     cfg.NodeID,
		Lines:      lines,
		CapturedAt: time.Now().UTC(),
	}
	if err := postAgentDebugBatch(cfg, batch); err != nil {
		cfg.DebugSink.prepend(lines)
		return err
	}
	return nil
}

func postAgentDebugBatch(cfg agentConfig, batch model.AgentDebugBatch) error {
	data, err := json.Marshal(map[string]any{"node_id": cfg.NodeID, "batch": batch})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, cfg.Server+"/api/agent/debug-events", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return agentHTTPError(resp, "post agent debug batch")
	}
	return nil
}

func postJSON(url string, bearerToken string, payload any, out any) error {
	return postJSONContext(context.Background(), url, bearerToken, payload, out)
}

func postJSONContext(ctx context.Context, url string, bearerToken string, payload any, out any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return agentHTTPError(resp, "post "+req.URL.Path)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func selfcheckControlPlane(server string) error {
	return selfcheckControlPlaneWithClient(server, httpClient)
}

func selfcheckControlPlaneWithClient(server string, client *http.Client) error {
	server = strings.TrimRight(server, "/")
	if server == "" {
		return fmt.Errorf("server URL is required")
	}
	req, err := http.NewRequest(http.MethodGet, server+"/api/health", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return agentHTTPError(resp, "selfcheck control plane")
	}
	return nil
}

type nftDomainSetConfig struct {
	Host   string
	Family string
	Table  string
	Set    string
	Set6   string
}

type nftDomainResolver func(context.Context, string) ([]string, error)
type nftCommandRunner func(context.Context, ...string) error

var (
	nftIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	dnsHostRe  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

func updateNFTDomainSet(ctx context.Context, cfg nftDomainSetConfig, resolver nftDomainResolver, runner nftCommandRunner) error {
	host, err := normalizeNFTDomainHost(cfg.Host)
	if err != nil {
		return err
	}
	if err := validateNFTSetTarget(cfg); err != nil {
		return err
	}
	addrs, err := resolver(ctx, host)
	if err != nil {
		return err
	}
	ipv4 := uniqueSortedIPs(addrs, 4)
	ipv6 := uniqueSortedIPs(addrs, 6)
	switch {
	case cfg.Set != "" && cfg.Set6 != "":
		if len(ipv4)+len(ipv6) == 0 {
			return fmt.Errorf("no A or AAAA records resolved for %s", host)
		}
	case cfg.Set != "":
		if len(ipv4) == 0 {
			return fmt.Errorf("no IPv4 A records resolved for %s", host)
		}
	case cfg.Set6 != "":
		if len(ipv6) == 0 {
			return fmt.Errorf("no IPv6 AAAA records resolved for %s", host)
		}
	}
	if cfg.Set != "" {
		if err := updateNFTSet(ctx, runner, cfg.Family, cfg.Table, cfg.Set, ipv4); err != nil {
			return err
		}
	}
	if cfg.Set6 != "" {
		if err := updateNFTSet(ctx, runner, cfg.Family, cfg.Table, cfg.Set6, ipv6); err != nil {
			return err
		}
	}
	return nil
}

func normalizeNFTDomainHost(host string) (string, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || len(host) > 253 || !dnsHostRe.MatchString(host) {
		return "", fmt.Errorf("invalid hostname %q", host)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) > 63 {
			return "", fmt.Errorf("invalid hostname %q: label too long", host)
		}
	}
	return host, nil
}

func validateNFTSetTarget(cfg nftDomainSetConfig) error {
	switch cfg.Family {
	case "inet", "ip", "ip6":
	default:
		return fmt.Errorf("unsupported nft family %q", cfg.Family)
	}
	if cfg.Set == "" && cfg.Set6 == "" {
		return fmt.Errorf("at least one nft set is required")
	}
	if cfg.Family == "ip" && cfg.Set6 != "" {
		return fmt.Errorf("IPv6 set requires nft family inet or ip6")
	}
	if cfg.Family == "ip6" && cfg.Set != "" {
		return fmt.Errorf("IPv4 set requires nft family inet or ip")
	}
	if !nftIdentRe.MatchString(cfg.Table) {
		return fmt.Errorf("invalid nft table %q", cfg.Table)
	}
	if cfg.Set != "" && !nftIdentRe.MatchString(cfg.Set) {
		return fmt.Errorf("invalid nft set %q", cfg.Set)
	}
	if cfg.Set6 != "" && !nftIdentRe.MatchString(cfg.Set6) {
		return fmt.Errorf("invalid nft set %q", cfg.Set6)
	}
	return nil
}

func lookupIPAddrs(ctx context.Context, host string) ([]string, error) {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if parsed := ip.IP; parsed != nil {
			out = append(out, parsed.String())
		}
	}
	return out, nil
}

func updateNFTSet(ctx context.Context, runner nftCommandRunner, family, table, set string, addrs []string) error {
	if err := runner(ctx, "flush", "set", family, table, set); err != nil {
		return err
	}
	if len(addrs) == 0 {
		return nil
	}
	return runner(ctx, "add", "element", family, table, set, "{ "+strings.Join(addrs, ", ")+" }")
}

func uniqueSortedIPs(values []string, version int) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		ip := net.ParseIP(strings.TrimSpace(value))
		if ip == nil {
			continue
		}
		var canonical string
		switch version {
		case 4:
			if ip.To4() == nil {
				continue
			}
			canonical = ip.To4().String()
		case 6:
			if ip.To4() != nil || ip.To16() == nil {
				continue
			}
			canonical = ip.To16().String()
		default:
			continue
		}
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	sort.Slice(out, func(i, j int) bool {
		if version == 4 {
			return bytes.Compare(net.ParseIP(out[i]).To4(), net.ParseIP(out[j]).To4()) < 0
		}
		return bytes.Compare(net.ParseIP(out[i]).To16(), net.ParseIP(out[j]).To16()) < 0
	})
	return out
}

func runNFTCommand(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "nft", args...) // #nosec G204 -- fixed nft binary; table and set pass nftIdentRe, elements are parsed IPs
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return fmt.Errorf("nft %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func envInt(key string) int {
	v := os.Getenv(key)
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	return n
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// checkServerTransport enforces that the node token is never sent in cleartext
// to a remote host. It returns an error when rawURL uses http:// to a
// non-loopback host and allowInsecure is false. https:// is always allowed;
// loopback http:// is allowed (token never leaves the host); a non-loopback
// http:// target is refused unless explicitly overridden. It is a pure function
// (no I/O) so it is unit-testable.
func checkServerTransport(rawURL string, allowInsecure bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid -server URL %q: %w", rawURL, err)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil // loopback cleartext never leaves the machine
		}
		if allowInsecure {
			log.Printf("warning: -server uses cleartext http:// to non-loopback host %q; the node token is sent in the clear (overridden by -allow-insecure-http)", u.Hostname())
			return nil
		}
		return fmt.Errorf("server %q uses cleartext http:// to a non-loopback host; the node token would leak. Use https:// (or pass -allow-insecure-http to override)", rawURL)
	default:
		return fmt.Errorf("server %q has unsupported scheme %q; use https:// (or http:// for loopback only)", rawURL, u.Scheme)
	}
}

// isLoopbackHost reports whether host (a URL hostname, no port) refers to the
// local machine: the literal "localhost", or any IP in 127.0.0.0/8 or ::1.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// watchSSHLogins streams sshd accepted-login lines from journald (preferred) or
// auth.log and reports each as an ssh_login event with the config current
// returns at that moment. It restarts the source if it ends. Requires read
// access to the logs (typically root).
func watchSSHLogins(ctx context.Context, current func() agentConfig) {
	for ctx.Err() == nil {
		cmd := sshLogCommand(ctx)
		if cmd == nil {
			log.Printf("ssh-alerts: no log source available (journalctl/auth.log)")
			return
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			log.Printf("ssh-alerts: stdout pipe: %v", err)
			time.Sleep(5 * time.Second)
			continue
		}
		if err := cmd.Start(); err != nil {
			log.Printf("ssh-alerts: start source: %v", err)
			time.Sleep(5 * time.Second)
			continue
		}
		_ = sshwatch.Stream(ctx, stdout, func(ev sshwatch.LoginEvent) { reportSSHLogin(current(), ev) })
		_ = cmd.Wait()
		if ctx.Err() != nil {
			return
		}
		time.Sleep(2 * time.Second)
	}
}

// journalSSHArgs is the journalctl invocation that follows accepted-login
// lines. OpenSSH 9.8 (Debian 13 / trixie) moved the per-connection work into
// the sshd-session helper, which logs under its own _COMM, so a filter on
// _COMM=sshd alone silently drops every login on those hosts. journalctl treats
// "+" as a logical OR between match groups, so both program names are followed.
// "-o cat" strips the program tag from the output; sshwatch.Parse handles the
// bare message either way.
var journalSSHArgs = []string{"-f", "-n", "0", "-o", "cat", "_COMM=sshd", "+", "_COMM=sshd-session"}

// authLogPaths is the file fallback used when journalctl is absent, in order of
// preference.
var authLogPaths = []string{"/var/log/auth.log", "/var/log/secure"}

func sshLogCommand(ctx context.Context) *exec.Cmd {
	name, args := sshLogSource(exec.LookPath, os.Stat)
	if name == "" {
		return nil
	}
	return exec.CommandContext(ctx, name, args...) // #nosec G204 -- journalctl or tail from PATH with fixed arguments
}

// sshLogSource picks the login log source: journalctl when present, otherwise
// tail -F over the first auth log file that exists. It returns an empty name
// when neither is available. lookPath and stat are injected so the choice is
// testable without the host's binaries or log files.
func sshLogSource(lookPath func(string) (string, error), stat func(string) (os.FileInfo, error)) (name string, args []string) {
	if path, err := lookPath("journalctl"); err == nil {
		return path, append([]string(nil), journalSSHArgs...)
	}
	tail, err := lookPath("tail")
	if err != nil {
		return "", nil
	}
	for _, p := range authLogPaths {
		if _, err := stat(p); err == nil {
			return tail, []string{"-n", "0", "-F", p}
		}
	}
	return "", nil
}

func reportSSHLogin(cfg agentConfig, ev sshwatch.LoginEvent) {
	if err := postAgentJSON(cfg, "/api/agent/event", map[string]any{
		"kind":    "ssh_login",
		"user":    ev.User,
		"address": ev.Address,
		"method":  ev.Method,
	}, nil); err != nil {
		log.Printf("ssh-alerts: report login: %v", err)
	}
}
