package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// The tests in this file run the whole agent, main included, as a child
// process against a control plane that offers it every order there is.

const agentProcessEnv = "LATTICE_TEST_AGENT_PROCESS"

// offeringServer answers every agent endpoint and records each request. mu
// guards every field below it.
type offeringServer struct {
	*httptest.Server

	mu     sync.Mutex
	config model.AgentConfig
	task   string // script of the task it hands out, once
	shell  bool   // whether it offers a terminal session
	// redirect answers the paths in redirected with a 307 to the same path
	// there.
	redirect   string
	redirected []string

	paths    []string
	bodies   map[string][]string
	taskSent bool
}

func newOfferingServer(t *testing.T) *offeringServer {
	t.Helper()
	s := &offeringServer{bodies: map[string][]string{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

func (s *offeringServer) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	path := r.URL.Path
	if strings.HasPrefix(path, "/api/agent/terminal/sessions/") {
		path = "/api/agent/terminal/sessions/*"
	}
	if !slices.Contains(s.paths, path) {
		s.paths = append(s.paths, path)
	}
	s.bodies[path] = append(s.bodies[path], string(raw))
	if slices.Contains(s.redirected, path) {
		w.Header().Set("Location", s.redirect+r.URL.Path)
		w.WriteHeader(http.StatusTemporaryRedirect)
		return
	}
	var out any = map[string]any{"ok": true}
	switch path {
	case "/api/agent/config":
		out = s.config
	case "/api/agent/tasks":
		tasks := []map[string]any{}
		if s.task != "" && !s.taskSent {
			s.taskSent = true
			tasks = append(tasks, map[string]any{"id": "task-1", "lease_id": "lease-1", "interpreter": "sh", "script": s.task, "timeout_sec": 10})
		}
		out = tasks
	case "/api/agent/monitors":
		out = []model.Monitor{}
	case "/api/agent/log-sources":
		out = map[string]any{"sources": []model.LogSource{{ID: "log-1", Path: "/var/log/system.log"}}}
	case "/api/agent/terminal/sessions":
		sessions := []model.TerminalSession{}
		if s.shell {
			sessions = append(sessions, model.TerminalSession{ID: "term-1", NodeID: "node-a", Shell: "/bin/sh", Cols: 80, Rows: 24})
		}
		out = map[string]any{"sessions": sessions}
	case "/api/agent/control/stream":
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (s *offeringServer) offerTerminal() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shell = true
}

func (s *offeringServer) called() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.paths)
	slices.Sort(out)
	return out
}

func (s *offeringServer) received(path string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.bodies[path])
}

type agentProcess struct {
	home string
	out  *lockedBuffer
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// startAgentProcess starts the agent on its own temporary home with every
// permission an operator can give, plus env. It stops it with the test.
func startAgentProcess(t *testing.T, server *offeringServer, env ...string) agentProcess {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return startAgentBinary(t, exe, server, env...)
}

// startAgentBinary is startAgentProcess with a copy of the test binary.
func startAgentBinary(t *testing.T, exe string, server *offeringServer, env ...string) agentProcess {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command(exe, "-interval", "200ms")
	cmd.Env = append([]string{
		agentProcessEnv + "=1",
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + os.Getenv("TMPDIR"),
		"LATTICE_HOME=" + home,
		"LATTICE_LOG_STATE_DIR=" + filepath.Join(home, "state"),
		"LATTICE_SERVER=" + server.URL,
		"LATTICE_NODE_ID=node-a",
		"LATTICE_NODE_TOKEN=token-a",
		"LATTICE_AGENT_ALLOW_EXEC=1",
		"LATTICE_AGENT_ALLOW_ROOT_EXEC=1",
		"LATTICE_AGENT_ALLOW_TERMINAL=1",
		"LATTICE_REPORT_FACTS=0",
		"LATTICE_IP_MODE=static",
		// Never a public resolver from a test, whatever mode is in force.
		"LATTICE_IP_RESOLVERS=" + server.URL + "/echo",
	}, env...)
	out := &lockedBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			t.Errorf("agent did not stop on SIGTERM")
		}
		if t.Failed() {
			log := out.String()
			t.Logf("end of the agent's output:\n%s", log[max(0, len(log)-4096):])
		}
	})
	return agentProcess{home: home, out: out}
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// everyOrder makes the server offer a task, a terminal, a log source, debug
// collection, a discovery script, a resolver and a fallback, and returns the
// files the task and the script would create.
func (s *offeringServer) everyOrder(t *testing.T) (taskMark, scriptMark string) {
	t.Helper()
	dir := t.TempDir()
	taskMark, scriptMark = filepath.Join(dir, "task"), filepath.Join(dir, "script")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.task = "touch '" + taskMark + "'"
	s.shell = true
	s.config = model.AgentConfig{
		Debug:           model.AgentDebugConfig{Enabled: true, Collect: true},
		IPConfig:        &model.NodeIPConfig{Mode: model.NodeIPModeScript, Script: "touch '" + scriptMark + "'"},
		FallbackServers: []string{s.URL + "0"},
	}
	return taskMark, scriptMark
}

// Without debug, a config fetch that fails is in the log once, and so is its
// recovery.
func TestAgentProcessLogsConfigFailureOnceAndItsRecovery(t *testing.T) {
	target, _ := newRedirectTarget(t)
	server := newOfferingServer(t)
	server.mu.Lock()
	server.redirect, server.redirected = target, []string{"/api/agent/config"}
	server.mu.Unlock()
	agent := startAgentProcess(t, server)
	waitFor(t, "three config fetches", func() bool { return len(server.received("/api/agent/config")) >= 3 })
	const failed, works = "agent config fetch failed", "agent config fetch works again"
	if text := agent.out.String(); strings.Count(text, failed) != 1 || strings.Contains(text, works) {
		t.Fatalf("the failure is logged %d times", strings.Count(text, failed))
	}
	server.mu.Lock()
	server.redirected = nil
	server.mu.Unlock()
	waitFor(t, "the recovery", func() bool { return strings.Contains(agent.out.String(), works) })
	fetches := len(server.received("/api/agent/config"))
	waitFor(t, "more fetches", func() bool { return len(server.received("/api/agent/config")) >= fetches+3 })
	if text := agent.out.String(); strings.Count(text, failed) != 1 || strings.Count(text, works) != 1 {
		t.Fatal("one failure and one recovery are logged more than once")
	}
}

// The control for the two tests after it: an open node takes what it is
// offered, so an order missing below is missing because of the level.
func TestAgentProcessOpenTakesOrders(t *testing.T) {
	server := newOfferingServer(t)
	taskMark, scriptMark := server.everyOrder(t)
	startAgentProcess(t, server)
	waitFor(t, "the task and the script", func() bool { return fileExists(taskMark) && fileExists(scriptMark) })
	for _, path := range []string{"/api/agent/config", "/api/agent/debug-events", "/api/agent/log-sources", "/api/agent/monitors", "/api/agent/task-result", "/api/agent/terminal/sessions/*", "/api/agent/trace-config"} {
		waitFor(t, path, func() bool { return len(server.received(path)) > 0 })
	}
	hello := decodeBody(t, server.received("/api/agent/hello")[0])
	if hello["level"] != "open" || hello["withheld"] != nil {
		t.Fatalf("hello of an open node: level=%v withheld=%v", hello["level"], hello["withheld"])
	}
}

func TestAgentProcessObserveReportsAndTakesNoOrders(t *testing.T) {
	server := newOfferingServer(t)
	taskMark, scriptMark := server.everyOrder(t)
	agent := startAgentProcess(t, server, "LATTICE_LEVEL=observe", "LATTICE_IP_MODE=script", "LATTICE_IP_SCRIPT=touch '"+scriptMark+"'",
		"LATTICE_ACCEPT_PUSHED_FALLBACKS=1")
	waitFor(t, "ten beats", func() bool { return len(server.received("/api/agent/metrics")) >= 10 })
	waitFor(t, "two config polls", func() bool { return len(server.received("/api/agent/config")) >= 3 })
	reports := []string{"/api/agent/config", "/api/agent/guard-reality", "/api/agent/hello", "/api/agent/metrics", "/api/agent/monitors", "/echo"}
	for _, path := range server.called() {
		if !slices.Contains(reports, path) {
			t.Errorf("an observe node called %s", path)
		}
	}
	if fileExists(taskMark) || fileExists(scriptMark) {
		t.Error("an observe node ran a script")
	}
	if fileExists(filepath.Join(agent.home, "state", fallbackServersFile)) {
		t.Error("an observe node stored a pushed fallback")
	}
	hello := decodeBody(t, server.received("/api/agent/hello")[0])
	if hello["level"] != "observe" || hello["host_facts"].(map[string]any)["hostname"] == nil {
		t.Errorf("hello of an observe node = %v", hello)
	}
	beat := decodeBody(t, server.received("/api/agent/metrics")[0])
	if beat["level"] != "observe" || beat["metrics"] == nil || beat["agent_runtime"].(map[string]any)["allow_exec"] != false {
		t.Errorf("heartbeat of an observe node = %v", beat)
	}
}

// A private node calls exactly two endpoints, whatever its flags allow and
// whatever the server offers.
func TestAgentProcessPrivateCallsTwoEndpoints(t *testing.T) {
	server := newOfferingServer(t)
	taskMark, scriptMark := server.everyOrder(t)
	startAgentProcess(t, server, "LATTICE_LEVEL=private", "LATTICE_REPORT_FACTS=1", "LATTICE_SSH_ALERTS=1", "LATTICE_SINGBOX_DISCOVER=1",
		"LATTICE_AGENT_DEBUG=1", "LATTICE_IP_MODE=script", "LATTICE_IP_SCRIPT=touch '"+scriptMark+"'", "LATTICE_ACCEPT_PUSHED_FALLBACKS=1",
		"LATTICE_PUBLIC_IP=198.51.100.7", "LATTICE_WG_IP=10.0.0.7")
	waitFor(t, "a heartbeat", func() bool { return len(server.received("/api/agent/metrics")) > 0 })
	// Ten intervals of the flag, which a private node does not follow.
	time.Sleep(2 * time.Second)
	if got, want := server.called(), []string{"/api/agent/hello", "/api/agent/metrics"}; !slices.Equal(got, want) {
		t.Fatalf("endpoints called = %v, want %v", got, want)
	}
	if n := len(server.received("/api/agent/metrics")); n != 1 {
		t.Errorf("%d heartbeats in two seconds, want 1", n)
	}
	if fileExists(taskMark) || fileExists(scriptMark) {
		t.Error("a private node ran a script")
	}
	for _, path := range []string{"/api/agent/hello", "/api/agent/metrics"} {
		assertPrivateBody(t, server.received(path)[0])
	}
}

func TestAgentProcessRefusesAnUnknownLevel(t *testing.T) {
	server := newOfferingServer(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = []string{agentProcessEnv + "=1", "HOME=" + t.TempDir(), "LATTICE_SERVER=" + server.URL, "LATTICE_NODE_ID=node-a",
		"LATTICE_NODE_TOKEN=token-a", "LATTICE_LEVEL=Private"}
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("the agent started")
	}
	if want := `refusing to start: LATTICE_LEVEL="Private" is not a level: use open, observe or private`; !strings.Contains(string(out), want) {
		t.Fatalf("output does not say %q:\n%s", want, out)
	}
	if called := server.called(); len(called) != 0 {
		t.Fatalf("it called %v first", called)
	}
}

func decodeBody(t *testing.T, raw string) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatalf("body %q: %v", raw, err)
	}
	return body
}
