package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/creack/pty"
)

const (
	terminalPollInterval  = 5 * time.Second
	terminalInputInterval = 250 * time.Millisecond
	terminalReadChunk     = 4096

	// Transport selector values (see -terminal-transport / LATTICE_TERMINAL_TRANSPORT).
	terminalTransportPoll   = "poll"   // legacy HTTP store-and-forward (default)
	terminalTransportStream = "stream" // agent-dialed WebSocket bridge (see terminal_stream.go)
)

type terminalManager struct {
	// cfg is read through config(): the main loop replaces it when the agent
	// moves to a fallback control plane or adopts its canonical node ID.
	cfgMu            sync.Mutex
	cfg              agentConfig
	controlCancel    context.CancelFunc
	mu               sync.Mutex
	active           map[string]struct{}
	controlConnected atomic.Bool
	// onTraceConfig receives pushed trace policy changes. The control socket is
	// shared, so this is where a trace push lands; it is optional so the
	// terminal loop still works on its own.
	onTraceConfig func(context.Context, model.TraceAgentConfig)
}

// newTerminalManager builds the terminal manager; run starts its loops.
func newTerminalManager(cfg agentConfig, onTraceConfig func(context.Context, model.TraceAgentConfig)) *terminalManager {
	return &terminalManager{cfg: cfg, active: map[string]struct{}{}, onTraceConfig: onTraceConfig}
}

func (m *terminalManager) config() agentConfig {
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()
	return m.cfg
}

// setConfig hands the manager the server and node ID later polls, control
// connections and sessions use. Running sessions keep their own copy; an
// open control stream is cancelled so it immediately reconnects to the new
// server or canonical node ID.
func (m *terminalManager) setConfig(cfg agentConfig) {
	m.cfgMu.Lock()
	endpointChanged := m.cfg.Server != cfg.Server || m.cfg.NodeID != cfg.NodeID
	m.cfg = cfg
	cancel := m.controlCancel
	m.cfgMu.Unlock()
	if endpointChanged && cancel != nil {
		cancel()
	}
}

// run polls for terminal sessions while the control socket is down and
// keeps the control socket connected, until ctx ends.
func (m *terminalManager) run(ctx context.Context) {
	manager := m
	go manager.runControlLoop(ctx)
	ticker := time.NewTicker(terminalPollInterval)
	defer ticker.Stop()
	for {
		if !manager.controlConnected.Load() {
			if err := manager.poll(ctx); err != nil {
				log.Printf("terminal poll error: %v", err)
			}
		} else {
			debugf(manager.config(), "terminal control stream connected; skipping fallback poll")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *terminalManager) startSession(ctx context.Context, session model.TerminalSession) bool {
	m.mu.Lock()
	if _, exists := m.active[session.ID]; exists {
		m.mu.Unlock()
		return false
	}
	m.active[session.ID] = struct{}{}
	m.mu.Unlock()
	runner := &terminalRunner{cfg: m.config(), session: session}
	go func() {
		defer m.remove(session.ID)
		if runner.cfg.frozen() {
			_ = runner.postStatus(model.TerminalFailed, errNodeFrozen.Error())
			return
		}
		sessionCtx, end := context.WithCancelCause(ctx)
		defer end(nil)
		go endWhenFrozen(sessionCtx, runner.cfg, end)
		runner.run(sessionCtx)
	}()
	return true
}

// endWhenFrozen ends an open session once the node is frozen.
func endWhenFrozen(ctx context.Context, cfg agentConfig, end context.CancelCauseFunc) {
	t := time.NewTicker(freezeWatchInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if cfg.frozen() {
				end(errNodeFrozen)
				return
			}
		}
	}
}

// killGroupWhenDone kills the shell's process group as soon as ctx ends,
// whatever request to the server the session is waiting on. The returned
// function ends the watch; it must run once, before the caller returns.
func killGroupWhenDone(ctx context.Context, cmd *exec.Cmd) (release func()) {
	killed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(killed)
		terminalSignalKill(cmd)
	})
	return func() {
		if !stop() {
			<-killed
		}
	}
}

// frozenReason is the status message of a session the freeze ended, or "".
func frozenReason(ctx context.Context) string {
	if errors.Is(context.Cause(ctx), errNodeFrozen) {
		return errNodeFrozen.Error()
	}
	return ""
}

func (m *terminalManager) poll(ctx context.Context) error {
	var body struct {
		Sessions []model.TerminalSession `json:"sessions"`
	}
	cfg := m.config()
	path := "/api/agent/terminal/sessions?node_id=" + url.QueryEscape(cfg.NodeID)
	if err := getAgentJSON(cfg, path, &body); err != nil {
		return err
	}
	for _, session := range body.Sessions {
		m.startSession(ctx, session)
	}
	return nil
}

func (m *terminalManager) remove(sessionID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.active, sessionID)
}

func (m *terminalManager) setControlConnected(connected bool) {
	m.controlConnected.Store(connected)
}

func (m *terminalManager) logControlError(err error) {
	if err != nil {
		debugf(m.config(), "terminal control stream error: %v", err)
	}
}

type terminalRunner struct {
	cfg         agentConfig
	session     model.TerminalSession
	inputCursor int64
}

// run selects the transport. The default (poll) path is unchanged; stream dials
// an outbound WebSocket per session and keeps the PTY alive across transient
// disconnects (see terminal_stream.go). NOTE (Phase 5): once stream is the
// default and has soaked, the poll path (runPoll, pollInputs, postEvents and the
// inputCursor field) is dead code to delete.
func (r *terminalRunner) run(ctx context.Context) {
	// Resolve the transport at session start: a server-pushed override (Phase 3
	// rollout lever) wins over the startup default; in-flight sessions already
	// running keep whichever transport they started with.
	if effectiveTerminalTransport(r.cfg.TerminalTransport) == terminalTransportStream {
		r.runStream(ctx)
		return
	}
	r.runPoll(ctx)
}

func (r *terminalRunner) runPoll(ctx context.Context) {
	shell, err := terminalShell(r.session.Shell)
	if err != nil {
		_ = r.postStatus(model.TerminalFailed, err.Error())
		return
	}
	if _, err := os.Stat(shell); err != nil {
		_ = r.postStatus(model.TerminalFailed, fmt.Sprintf("shell not available: %v", err))
		return
	}
	// Not CommandContext, which would kill the shell alone when ctx ends;
	// killGroupWhenDone kills its process group.
	cmd := exec.Command(shell) // #nosec G204 -- terminalShell allows five fixed shells, and only under -allow-terminal
	cmd.Env = terminalShellEnv(os.Environ(), r.session.ID, r.cfg.NodeID)
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(r.session.Cols), Rows: uint16(r.session.Rows)}) // #nosec G115 -- a window size; the kernel takes any 16 bits, so a wrap only mis-sizes this terminal
	if err != nil {
		_ = r.postStatus(model.TerminalFailed, err.Error())
		return
	}
	defer ptmx.Close()
	defer killGroupWhenDone(ctx, cmd)()
	if err := r.postStatus(model.TerminalOpen, ""); err != nil {
		log.Printf("terminal status post error: %v", err)
	}

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, terminalReadChunk)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				data := string(bytes.Clone(buf[:n]))
				if err := r.postEvents([]model.TerminalEvent{{Kind: "output", Data: data}}); err != nil {
					log.Printf("terminal output post error: %v", err)
				}
			}
			if err != nil {
				if err != io.EOF && ctx.Err() == nil {
					debugf(r.cfg, "terminal read ended: session=%s err=%v", r.session.ID, err)
				}
				return
			}
		}
	}()

	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()

	// Closing the PTY only hangs up the terminal; a child that ignored SIGHUP
	// or detached with nohup kept running as the agent's user after the
	// operator closed the session. Every exit path that did not come from the
	// shell exiting on its own kills the whole process group, the way the
	// stream transport already does.
	inputTicker := time.NewTicker(terminalInputInterval)
	defer inputTicker.Stop()
	var waitErr error
	finished := false
	shellExited := false
	for !finished {
		select {
		case <-ctx.Done():
			waitErr = ctx.Err()
			finished = true
		case waitErr = <-waitDone:
			shellExited = true
			finished = true
		case <-inputTicker.C:
			if err := r.pollInputs(ptmx); err != nil {
				if errors.Is(err, errTerminalSessionGone) || errors.Is(err, errTerminalClosedByOperator) {
					_ = ptmx.Close()
					waitErr = err
					finished = true
					continue
				}
				log.Printf("terminal input poll error: %v", err)
			}
		}
	}
	if !shellExited {
		if ctx.Err() == nil { // otherwise killGroupWhenDone has it
			terminalSignalKill(cmd)
		}
		<-waitDone
	}
	_ = ptmx.Close()
	<-readDone
	if waitErr != nil && ctx.Err() == nil {
		_ = r.postStatus(model.TerminalClosed, waitErr.Error())
		return
	}
	_ = r.postStatus(model.TerminalClosed, frozenReason(ctx))
}

func (r *terminalRunner) pollInputs(ptmx *os.File) error {
	var body struct {
		Inputs []model.TerminalInput `json:"inputs"`
	}
	path := fmt.Sprintf("/api/agent/terminal/sessions/%s/inputs?node_id=%s&cursor=%d",
		url.PathEscape(r.session.ID), url.QueryEscape(r.cfg.NodeID), r.inputCursor)
	if err := getAgentJSON(r.cfg, path, &body); err != nil {
		if status, ok := agentHTTPStatusCode(err); ok && (status == http.StatusNotFound || status == http.StatusGone) {
			return errTerminalSessionGone
		}
		return err
	}
	for _, input := range body.Inputs {
		if input.Seq > r.inputCursor {
			r.inputCursor = input.Seq
		}
		switch input.Kind {
		case "data":
			if input.Data != "" {
				if _, err := ptmx.Write([]byte(input.Data)); err != nil {
					return err
				}
			}
		case "resize":
			if input.Cols > 0 && input.Rows > 0 {
				if err := pty.Setsize(ptmx, &pty.Winsize{Cols: uint16(input.Cols), Rows: uint16(input.Rows)}); err != nil { // #nosec G115 -- a window size; the kernel takes any 16 bits, so a wrap only mis-sizes this terminal
					return err
				}
			}
		case "close":
			_ = ptmx.Close()
			return errTerminalClosedByOperator
		}
	}
	return nil
}

// errTerminalClosedByOperator ends the poll loop on a close input so the
// process group is killed, instead of waiting for the shell to notice the
// hang-up on its own.
var errTerminalClosedByOperator = errors.New("terminal closed by operator")

func (r *terminalRunner) postStatus(status, message string) error {
	return r.postTerminalPayload(map[string]any{
		"status": status,
		"error":  message,
	})
}

func (r *terminalRunner) postEvents(events []model.TerminalEvent) error {
	return r.postTerminalPayload(map[string]any{
		"events": events,
	})
}

func (r *terminalRunner) postTerminalPayload(payload map[string]any) error {
	payload["node_id"] = r.cfg.NodeID
	path := "/api/agent/terminal/sessions/" + url.PathEscape(r.session.ID) + "/events"
	return postJSON(r.cfg.Server+path, r.cfg.Token, payload, nil)
}

func getAgentJSON(cfg agentConfig, path string, out any) error {
	req, err := http.NewRequest(http.MethodGet, cfg.Server+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return agentHTTPError(resp, "get "+path)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// terminalShells are the shells a session may start: the five the server
// normalises every request to (normalizeTerminalShell). The path comes from
// the server and the agent may be root, so the agent holds it to them too.
var terminalShells = map[string]bool{
	"/bin/sh": true, "/bin/bash": true, "/usr/bin/bash": true, "/usr/bin/zsh": true, "/bin/zsh": true,
}

// terminalShell is the shell for a session: /bin/sh when the server names
// none, an error for any path outside terminalShells.
func terminalShell(requested string) (string, error) {
	if requested == "" {
		return "/bin/sh", nil
	}
	if !terminalShells[requested] {
		return "", fmt.Errorf("shell %q is not an allowed terminal shell", requested)
	}
	return requested, nil
}
