package collect

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

const sampleSNMP = `Ip: Forwarding DefaultTTL InReceives InHdrErrors
Ip: 1 64 123456 0
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts
Tcp: 1 200 120000 -1 40 20 1 2 15 9999 8888 42 0 5
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
Udp: 50000 12 3 48000 120 666 0 0 0
`

const sampleNetstat = `TcpExt: SyncookiesSent SyncookiesRecv ListenOverflows ListenDrops TCPTimeouts
TcpExt: 0 0 7 19 3
IpExt: InNoRoutes InTruncatedPkts
IpExt: 0 0
`

const sampleSSOutput = `udp   UNCONN 0      0            *:37443            *:*    users:(("sing-box",pid=1821,fd=12))
	 skmem:(r0,rb16777216,t0,tb16777216,f0,w0,o0,bl0,d5)
tcp   LISTEN 0      511    0.0.0.0:8880       0.0.0.0:*    users:(("nginx",pid=912,fd=6))
	 skmem:(r0,rb131072,t0,tb16384,f0,w0,o0,bl0,d0)
tcp   LISTEN 0      4096 127.0.0.1:18080      0.0.0.0:*    users:(("xray",pid=1104,fd=8))
	 skmem:(r0,rb131072,t0,tb16384,f0,w0,o0,bl0,d0)
tcp   LISTEN 0      4096      [::]:443           [::]:*    users:(("nginx",pid=912,fd=7))
	 skmem:(r0,rb262144,t0,tb65536,f0,w0,o0,bl0,d2)
udp   UNCONN 0      0   127.0.0.53%lo:53      0.0.0.0:*    users:(("systemd-resolve",pid=410,fd=13))
	 skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d0)
`

func TestParseProcNetCounters(t *testing.T) {
	snap, err := ParseProcNetCounters([]byte(sampleSNMP), []byte(sampleNetstat))
	if err != nil {
		t.Fatalf("ParseProcNetCounters: %v", err)
	}
	if snap.UDPInErrors != 3 || snap.UDPRcvbufErrors != 120 || snap.UDPSndbufErrors != 666 {
		t.Fatalf("udp counters wrong: %+v", snap)
	}
	if snap.TCPRetransSegs != 42 || snap.ListenOverflows != 7 || snap.ListenDrops != 19 {
		t.Fatalf("tcp counters wrong: %+v", snap)
	}
}

func TestParseProcNetCountersRejectsMalformed(t *testing.T) {
	if _, err := ParseProcNetCounters([]byte("Udp: A B\nUdp: 1\n"), nil); err == nil {
		t.Fatal("expected error for mismatched column counts")
	}
}

func TestParseSSSocketMem(t *testing.T) {
	entries, err := ParseSSSocketMem([]byte(sampleSSOutput))
	if err != nil {
		t.Fatalf("ParseSSSocketMem: %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("expected 5 entries, got %d: %+v", len(entries), entries)
	}

	var foundHy2, foundNginx8880, foundLoopbackDNS bool
	for _, e := range entries {
		if e.Proto == "udp" && e.Port == 37443 && e.Process == "sing-box" {
			foundHy2 = true
			if e.RB != 16777216 || e.TB != 16777216 || e.Drops != 5 || e.PID != 1821 {
				t.Fatalf("hy2 entry mismatch: %+v", e)
			}
		}
		if e.Proto == "tcp" && e.Port == 8880 && e.Process == "nginx" {
			foundNginx8880 = true
			if e.RB != 131072 || e.TB != 16384 {
				t.Fatalf("nginx 8880 mismatch: %+v", e)
			}
		}
		if e.Proto == "udp" && e.Port == 53 && e.Address == "127.0.0.53" {
			foundLoopbackDNS = true
		}
	}
	if !foundHy2 || !foundNginx8880 || !foundLoopbackDNS {
		t.Fatalf("missing expected entries: hy2=%v nginx=%v dns=%v", foundHy2, foundNginx8880, foundLoopbackDNS)
	}
}

func TestParseSSSocketMemMergesDuplicateWorkersAfterContinuationLine(t *testing.T) {
	// Real ss -tunlpmH output with two SO_REUSEPORT nginx workers on :80
	// followed by an unrelated sing-box listener. Each worker's skmem appears on
	// the continuation line right below its socket line.
	raw := `tcp   LISTEN 0      511    0.0.0.0:80       0.0.0.0:*    users:(("nginx",pid=101,fd=6))
	 skmem:(r0,rb262144,t0,tb65536,f0,w0,o0,bl0,d3)
tcp   LISTEN 0      511    0.0.0.0:80       0.0.0.0:*    users:(("nginx",pid=102,fd=6))
	 skmem:(r0,rb131072,t0,tb32768,f0,w0,o0,bl0,d7)
udp   UNCONN 0      0            *:37443            *:*    users:(("sing-box",pid=200,fd=10))
	 skmem:(r0,rb16777216,t0,tb16777216,f0,w0,o0,bl0,d1)
`
	entries, err := ParseSSSocketMem([]byte(raw))
	if err != nil {
		t.Fatalf("ParseSSSocketMem: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 merged entries, got %d: %+v", len(entries), entries)
	}
	nginx := entries[0]
	if nginx.Process != "nginx" || nginx.Port != 80 || nginx.RB != 131072 || nginx.TB != 32768 || nginx.Drops != 10 {
		t.Fatalf("nginx merged worker stats wrong (want min rb=131072 tb=32768 sum drops=10): %+v", nginx)
	}
	sb := entries[1]
	if sb.Process != "sing-box" || sb.Port != 37443 || sb.RB != 16777216 || sb.Drops != 1 {
		t.Fatalf("sing-box entry corrupted by duplicate worker skmem: %+v", sb)
	}
}

func TestCommandCacheRunsSSOncePerCycle(t *testing.T) {
	var ssCalls atomic.Int32
	runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "ss" {
			ssCalls.Add(1)
			return []byte(sampleSSOutput), nil
		}
		return nil, errors.New("unexpected command")
	}
	cache := NewCommandCache(runner)
	ctx := context.Background()

	out1, err := cache.Run(ctx, "ss", "-tunlpmH")
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	out2, err := cache.Run(ctx, "ss", "-tunlpmH")
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if ssCalls.Load() != 1 {
		t.Fatalf("expected ss to run once per cycle, ran %d times", ssCalls.Load())
	}
	if string(out1) != string(out2) {
		t.Fatalf("cached output mismatch")
	}

	cache.Reset()
	if _, err := cache.Run(ctx, "ss", "-tunlpmH"); err != nil {
		t.Fatalf("after reset: %v", err)
	}
	if ssCalls.Load() != 2 {
		t.Fatalf("expected ss to run again after reset, count=%d", ssCalls.Load())
	}
}

func TestSchedulerCadenceHashSuppressionAndVeto(t *testing.T) {
	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	var ssCalls atomic.Int32
	ssPayload := sampleSSOutput

	runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "ss" {
			ssCalls.Add(1)
			return []byte(ssPayload), nil
		}
		return nil, errors.New("unexpected")
	}

	readFile := func(path string) ([]byte, error) {
		switch path {
		case "/proc/net/snmp":
			return []byte(sampleSNMP), nil
		case "/proc/net/netstat":
			return []byte(sampleNetstat), nil
		default:
			return nil, errors.New("not found")
		}
	}

	sched := NewScheduler(SchedulerOptions{
		NodeID:     "node-gomami-jp",
		FullResend: 30 * time.Minute,
		Now:        func() time.Time { return now },
		Runner:     runner,
		Collectors: []Collector{
			KernelNetCollector{ReadFile: readFile, Interval: 10 * time.Second},
			SockMemCollector{Interval: 60 * time.Second},
		},
	})

	// Tick 1 (t=0): both collectors run and emit full batches.
	res1 := sched.Tick(context.Background(), false)
	if len(res1) != 2 || !res1[0].Emit || !res1[1].Emit || res1[0].Batch.HashOnly || res1[1].Batch.HashOnly {
		t.Fatalf("tick 1 unexpected: %+v", res1)
	}
	if ssCalls.Load() != 1 {
		t.Fatalf("expected 1 ss call on tick 1, got %d", ssCalls.Load())
	}

	// Verify kernel.net_counters value shape.
	var kn KernelNetSnapshot
	if err := json.Unmarshal(res1[0].Batch.Facts[0].Value, &kn); err != nil {
		t.Fatalf("unmarshal kernelnet fact: %v", err)
	}
	if kn.UDPSndbufErrors != 666 {
		t.Fatalf("expected udp_sndbuf_errors=666, got %d", kn.UDPSndbufErrors)
	}

	// Tick 2 (t=10s): only kernelnet is due; unchanged hash suppresses full upload.
	now = now.Add(10 * time.Second)
	res2 := sched.Tick(context.Background(), false)
	if len(res2) != 1 || res2[0].Collector != "kernelnet" || res2[0].Emit {
		t.Fatalf("tick 2 should suppress unchanged kernelnet, got %+v", res2)
	}
	if ssCalls.Load() != 1 {
		t.Fatalf("sockmem should not have run at t=10s, ssCalls=%d", ssCalls.Load())
	}

	// Tick 3 (t=60s) with keepalive enabled: both run, unchanged hashes emit HashOnly keepalives.
	now = now.Add(50 * time.Second)
	res3 := sched.Tick(context.Background(), true)
	if len(res3) != 2 {
		t.Fatalf("tick 3 expected 2 results, got %d", len(res3))
	}
	for _, r := range res3 {
		if !r.Emit || !r.Batch.HashOnly || len(r.Batch.Facts) != 0 {
			t.Fatalf("expected hash-only keepalive for %s, got %+v", r.Collector, r)
		}
	}

	// Tick 4 (t=120s): ss output changes (drop counter rises) -> sockmem emits full batch.
	now = now.Add(60 * time.Second)
	ssPayload = sampleSSOutput + "tcp   LISTEN 0      128    0.0.0.0:9090       0.0.0.0:*    users:((\"caddy\",pid=2222,fd=5))\n\t skmem:(r0,rb131072,t0,tb16384,f0,w0,o0,bl0,d0)\n"
	res4 := sched.Tick(context.Background(), false)
	var sockRes *StepResult
	for i := range res4 {
		if res4[i].Collector == "sockmem" {
			sockRes = &res4[i]
		}
	}
	if sockRes == nil || !sockRes.Emit || sockRes.Batch.HashOnly || len(sockRes.Batch.Entities) != 4 { // the two loopback listeners are left out
		t.Fatalf("expected full sockmem batch on change, got %+v", sockRes)
	}

	// Tick 5 (t=35m): FullResend elapsed -> unchanged collectors re-emit full batch to heal lost state.
	now = now.Add(35 * time.Minute)
	res5 := sched.Tick(context.Background(), false)
	if len(res5) != 2 || !res5[0].Emit || res5[0].Batch.HashOnly || !res5[1].Emit || res5[1].Batch.HashOnly {
		t.Fatalf("expected full resend after 30m, got %+v", res5)
	}

	// SyncStoredHash mismatch forces next due tick to send full payload.
	sched.SyncStoredHash("kernelnet", "server-lost-state")
	now = now.Add(10 * time.Second)
	res6 := sched.Tick(context.Background(), false)
	if len(res6) != 1 || !res6[0].Emit || res6[0].Batch.HashOnly {
		t.Fatalf("expected full resend after stored hash mismatch, got %+v", res6)
	}

	// MarkUnsent resets cadence and hash so a failed upload retries immediately on the next tick.
	sched.MarkUnsent("sockmem")
	resRetry := sched.Tick(context.Background(), false)
	if len(resRetry) != 1 || resRetry[0].Collector != "sockmem" || !resRetry[0].Emit || resRetry[0].Batch.HashOnly {
		t.Fatalf("expected immediate full retry for sockmem after MarkUnsent, got %+v", resRetry)
	}

	// Disabled collector (node-side veto) never runs.
	vetoed := NewScheduler(SchedulerOptions{
		NodeID:     "node-veto",
		Now:        func() time.Time { return now },
		Runner:     runner,
		Disabled:   []string{"sockmem"},
		Collectors: []Collector{KernelNetCollector{ReadFile: readFile}, SockMemCollector{}},
	})
	resVeto := vetoed.Tick(context.Background(), false)
	if len(resVeto) != 1 || resVeto[0].Collector != "kernelnet" {
		t.Fatalf("disabled collector ran despite veto: %+v", resVeto)
	}
}
