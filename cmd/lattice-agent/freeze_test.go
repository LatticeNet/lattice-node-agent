package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func freeze(t *testing.T, home string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(home, freezeFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func lift(t *testing.T, home string) {
	t.Helper()
	if err := os.Remove(filepath.Join(home, freezeFileName)); err != nil {
		t.Fatal(err)
	}
}

func TestFreezeSwitchFollowsTheFile(t *testing.T) {
	home := t.TempDir()
	sw := newFreezeSwitch(home, "")
	if sw.frozen() {
		t.Fatal("frozen without the file")
	}
	freeze(t, home)
	if !sw.frozen() {
		t.Fatal("not frozen with the file")
	}
	lift(t, home)
	if sw.frozen() {
		t.Fatal("still frozen after the file went")
	}
	for _, tc := range []struct {
		home, executable string
		want             []string
	}{
		{" ", "", []string{"/opt/lattice/freeze"}},
		{"", "/opt/lattice/lattice-agent", []string{"/opt/lattice/freeze"}},
		{"", "/opt/lattice/node-agent/lattice-agent", []string{"/opt/lattice/freeze", "/opt/lattice/node-agent/freeze"}},
		{"/srv/agent", "/usr/local/bin/lattice-agent", []string{"/srv/agent/freeze", "/usr/local/bin/freeze"}},
	} {
		if got := newFreezeSwitch(tc.home, tc.executable).paths; !slices.Equal(got, tc.want) {
			t.Errorf("paths for home %q and binary %q = %v, want %v", tc.home, tc.executable, got, tc.want)
		}
	}
	if newFreezeSwitch(filepath.Join(home, "absent"), "").frozen() {
		t.Error("a missing home reads as frozen")
	}
}

// captureLog returns what fn writes to the agent's log.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	fn()
	return out.String()
}

func TestEveryFileFreezesAndADirectoryDoesNot(t *testing.T) {
	dir := t.TempDir()
	program := filepath.Join(dir, "program")
	if err := os.WriteFile(program, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		put  func(path string) error
		want bool
	}{
		"file":              {func(p string) error { return os.WriteFile(p, nil, 0o644) }, true},
		"link to a file":    {func(p string) error { return os.Symlink(plain, p) }, true},
		"directory":         {func(p string) error { return os.Mkdir(p, 0o755) }, false},
		"program":           {func(p string) error { return os.WriteFile(p, nil, 0o755) }, true},
		"link to a program": {func(p string) error { return os.Symlink(program, p) }, true},
		"link to nothing":   {func(p string) error { return os.Symlink(filepath.Join(dir, "absent"), p) }, true},
		"link to itself":    {func(p string) error { return os.Symlink(p, p) }, true},
		"link to directory": {func(p string) error { return os.Symlink(dir, p) }, false},
	} {
		home := t.TempDir()
		path := filepath.Join(home, freezeFileName)
		if err := tc.put(path); err != nil {
			t.Fatal(err)
		}
		sw := newFreezeSwitch(home, "")
		text := captureLog(t, func() {
			if got := sw.frozen(); got != tc.want {
				t.Errorf("%s: frozen = %v, want %v", name, got, tc.want)
			}
			sw.frozen()
		})
		if strings.Count(text, "\n") != 1 || !strings.Contains(text, path) {
			t.Errorf("%s: the log does not name it once: %q", name, text)
		}
	}
}

// With a file at both places, the log follows the one that still counts.
func TestFreezeLogNamesTheFileThatStillCounts(t *testing.T) {
	home, beside := t.TempDir(), t.TempDir()
	freeze(t, home)
	freeze(t, beside)
	sw := newFreezeSwitch(home, filepath.Join(beside, "lattice-agent"))
	for _, step := range []struct {
		do     func()
		frozen bool
		want   string
	}{
		{func() {}, true, filepath.Join(home, freezeFileName) + " exists"},
		{func() { lift(t, home) }, true, filepath.Join(beside, freezeFileName) + " exists"},
		{func() {}, true, ""},
		{func() { lift(t, beside) }, false, "may start again"},
	} {
		step.do()
		text := captureLog(t, func() {
			if got := sw.frozen(); got != step.frozen {
				t.Errorf("frozen = %v, want %v", got, step.frozen)
			}
		})
		if step.want == "" && text != "" || !strings.Contains(text, step.want) {
			t.Errorf("log = %q, want %q", text, step.want)
		}
	}
}

func TestFreezeSwitchThatCannotLookIsFrozen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can look into every directory")
	}
	home := filepath.Join(t.TempDir(), "home")
	if err := os.Mkdir(home, 0o000); err != nil {
		t.Fatal(err)
	}
	if !newFreezeSwitch(home, "").frozen() {
		t.Error("an unreadable home reads as not frozen")
	}
}

// The file is looked for before every task, so a freeze that lands while a
// batch runs stops the rest of the batch.
func TestFreezeStopsTheRestOfABatch(t *testing.T) {
	home := t.TempDir()
	cfg := agentConfig{Server: "http://127.0.0.1:1", NodeID: "node-a", Freeze: newFreezeSwitch(home, "")}
	server := newPlaneStub(t)
	cfg.Server = server.URL
	var ran []string
	runner := taskRunnerFunc(func(task model.Task) model.TaskResult {
		ran = append(ran, task.ID)
		freeze(t, home)
		return model.TaskResult{TaskID: task.ID, LeaseID: task.LeaseID}
	})
	batch := []leasedAgentTask{{Task: model.Task{ID: "one", LeaseID: "l1"}}, {Task: model.Task{ID: "two", LeaseID: "l2"}}}
	if err := executeTasks(context.Background(), cfg, runner, nil, nil, batch, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ran, []string{"one"}) {
		t.Fatalf("ran %v, want only the task started before the freeze", ran)
	}
	if server.count("/api/agent/task-result") != 1 {
		t.Error("the finished task's result was not reported")
	}
}

type taskRunnerFunc func(model.Task) model.TaskResult

func (f taskRunnerFunc) Run(task model.Task) model.TaskResult { return f(task) }

// A node frozen before it starts takes no order and reports; lifting the
// freeze lets the same process take them.
func TestAgentProcessFrozenTakesNoOrdersUntilLifted(t *testing.T) {
	server := newOfferingServer(t)
	taskMark, scriptMark := server.everyOrder(t)
	home := t.TempDir()
	freeze(t, home)
	startAgentProcess(t, server, "LATTICE_HOME="+home)
	waitFor(t, "beats", func() bool { return len(server.received("/api/agent/metrics")) >= 8 })
	waitFor(t, "the terminal's refusal", func() bool {
		return strings.Contains(strings.Join(server.received("/api/agent/terminal/sessions/*"), ""), errNodeFrozen.Error())
	})
	if fileExists(taskMark) || fileExists(scriptMark) || slices.Contains(server.called(), "/api/agent/tasks") {
		t.Fatalf("a frozen node took an order; endpoints %v", server.called())
	}
	if strings.Contains(strings.Join(server.received("/api/agent/terminal/sessions/*"), ""), `"status":"open"`) {
		t.Error("a frozen node opened a terminal")
	}
	for _, path := range []string{"/api/agent/hello", "/api/agent/metrics"} {
		if body := decodeBody(t, server.received(path)[0]); body["frozen"] != true {
			t.Errorf("%s does not say frozen", path)
		}
	}
	lift(t, home)
	waitFor(t, "the task and the script", func() bool { return fileExists(taskMark) && fileExists(scriptMark) })
	waitFor(t, "a hello without frozen", func() bool {
		hellos := server.received("/api/agent/hello")
		return decodeBody(t, hellos[len(hellos)-1])["frozen"] == nil
	})
}

// The file counts beside the running binary too, whatever LATTICE_HOME says.
func TestAgentProcessLooksForTheFreezeBesideItsBinary(t *testing.T) {
	server := newOfferingServer(t)
	taskMark, _ := server.everyOrder(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lattice-agent"), raw, 0o700); err != nil {
		t.Fatal(err)
	}
	freeze(t, dir)
	startAgentBinary(t, filepath.Join(dir, "lattice-agent"), server)
	waitFor(t, "beats", func() bool { return len(server.received("/api/agent/metrics")) >= 8 })
	if fileExists(taskMark) || slices.Contains(server.called(), "/api/agent/tasks") {
		t.Fatal("the agent took a task")
	}
	if body := decodeBody(t, server.received("/api/agent/metrics")[0]); body["frozen"] != true {
		t.Error("the heartbeat does not say frozen")
	}
	lift(t, dir)
	waitFor(t, "the task", func() bool { return fileExists(taskMark) })
}

func TestAgentProcessFreezeClosesOpenTerminals(t *testing.T) {
	for _, transport := range []string{terminalTransportPoll, terminalTransportStream} {
		t.Run(transport, func(t *testing.T) {
			server := newOfferingServer(t)
			server.offerTerminal()
			home := t.TempDir()
			startAgentProcess(t, server, "LATTICE_HOME="+home, "LATTICE_TERMINAL_TRANSPORT="+transport)
			posted := func(needle string) bool {
				return strings.Contains(strings.Join(server.received("/api/agent/terminal/sessions/*"), ""), needle)
			}
			open := func() bool { return posted(`"status":"open"`) }
			if transport == terminalTransportStream {
				open = func() bool { return slices.Contains(server.called(), "/api/agent/terminal/stream") }
			}
			waitFor(t, "an open terminal", open)
			freeze(t, home)
			waitFor(t, "the close", func() bool {
				return posted(`"status":"` + model.TerminalClosed + `"`)
			})
			if !posted(errNodeFrozen.Error()) {
				t.Errorf("the close does not say why: %v", server.received("/api/agent/terminal/sessions/*"))
			}
			beats := len(server.received("/api/agent/metrics"))
			waitFor(t, "beats while frozen", func() bool { return len(server.received("/api/agent/metrics")) >= beats+3 })
		})
	}
}

// The freeze kills the shell's whole process group, not only the shell, and
// does not wait for a control plane that holds the session's request open.
// set +m keeps the loop in that group, and the trap keeps the hang-up from
// ending it.
func TestFreezeKillsTheTerminalProcessGroup(t *testing.T) {
	home := t.TempDir()
	mark := filepath.Join(t.TempDir(), "alive")
	held := make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/inputs") {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if r.URL.Query().Get("cursor") != "0" {
			<-held
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"inputs": []model.TerminalInput{{
			Seq: 1, Kind: "data", Data: "set +m; (trap '' HUP; while :; do date >> '" + mark + "'; sleep 0.1; done)\n",
		}}})
	}))
	defer server.Close()
	defer release()
	cfg := agentConfig{Server: server.URL, NodeID: "node-a", Token: "token-a", TerminalTransport: terminalTransportPoll, Freeze: newFreezeSwitch(home, "")}
	m := newTerminalManager(cfg, nil)
	m.startSession(t.Context(), model.TerminalSession{ID: "term-1", NodeID: "node-a", Shell: "/bin/sh", Cols: 80, Rows: 24})
	waitFor(t, "the loop in the terminal", func() bool { return fileExists(mark) })
	freeze(t, home)
	size := func() int64 {
		info, err := os.Stat(mark)
		if err != nil {
			t.Fatal(err)
		}
		return info.Size()
	}
	waitFor(t, "the loop's end", func() bool {
		before := size()
		time.Sleep(400 * time.Millisecond)
		return size() == before
	})
	release()
	waitFor(t, "the session's end", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.active) == 0
	})
}
