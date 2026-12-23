package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-node-agent/internal/cpclient"
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/gorilla/websocket"
)

const (
	terminalControlPath        = "/api/agent/control/stream"
	terminalControlReadLimit   = 16 * 1024
	terminalControlDialTimeout = 15 * time.Second
	terminalControlBackoffMin  = 1 * time.Second
	terminalControlBackoffMax  = 30 * time.Second
)

// terminalControlDialer dials the control socket the way every other agent
// request reaches the server: through HTTP_PROXY / HTTPS_PROXY / NO_PROXY
// when the host sets them, as http.DefaultTransport does. A websocket.Dialer
// follows no redirect.
func terminalControlDialer() *websocket.Dialer {
	return &websocket.Dialer{HandshakeTimeout: terminalControlDialTimeout, Proxy: http.ProxyFromEnvironment}
}

type terminalControlMessage struct {
	Type    string                `json:"type"`
	Session model.TerminalSession `json:"session,omitempty"`
	// Trace carries a pushed trace policy change. The server has been sending
	// these; without a field to decode into, every push was silently dropped
	// and the control was only ever as fast as the poll it was meant to
	// short-circuit.
	Trace *model.TraceAgentConfig `json:"trace,omitempty"`
}

func (m *terminalManager) runControlLoop(ctx context.Context) {
	backoff := terminalControlBackoffMin
	for ctx.Err() == nil {
		if err := m.runControlOnce(ctx); err != nil && ctx.Err() == nil {
			m.logControlError(err)
		}
		m.setControlConnected(false)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < terminalControlBackoffMax {
			backoff *= 2
			if backoff > terminalControlBackoffMax {
				backoff = terminalControlBackoffMax
			}
		}
	}
}

func (m *terminalManager) runControlOnce(ctx context.Context) error {
	onceCtx, cancelOnce := context.WithCancel(ctx)
	defer cancelOnce()
	m.cfgMu.Lock()
	cfg := m.cfg
	m.controlCancel = cancelOnce
	m.cfgMu.Unlock()
	defer func() {
		m.cfgMu.Lock()
		m.controlCancel = nil
		m.cfgMu.Unlock()
	}()

	controlURL, err := terminalControlURL(cfg.Server, cfg.NodeID)
	if err != nil {
		return err
	}
	dialer := terminalControlDialer()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+cfg.Token)
	conn, resp, err := dialer.DialContext(onceCtx, controlURL, header)
	if err != nil {
		if resp != nil {
			if redirect := cpclient.Redirect(resp.StatusCode); redirect != nil {
				return fmt.Errorf("terminal control stream: %w", redirect)
			}
			return fmt.Errorf("terminal control stream: server returned %s", resp.Status)
		}
		return err
	}
	doneClose := make(chan struct{})
	go func() {
		select {
		case <-onceCtx.Done():
			_ = conn.Close()
		case <-doneClose:
		}
	}()
	defer func() {
		close(doneClose)
		_ = conn.Close()
	}()
	conn.SetReadLimit(terminalControlReadLimit)
	m.setControlConnected(true)
	debugf(cfg, "terminal control stream connected")
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		var msg terminalControlMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			debugf(cfg, "terminal control message decode error: %v", err)
			continue
		}
		switch msg.Type {
		case "trace.config":
			if msg.Trace == nil {
				debugf(cfg, "trace control message carried no config")
				continue
			}
			if m.onTraceConfig != nil {
				m.onTraceConfig(onceCtx, *msg.Trace)
			}

		case "terminal.open":
			if msg.Session.ID == "" || msg.Session.NodeID != cfg.NodeID {
				debugf(cfg, "terminal control ignored invalid session: type=%s session=%s node=%s", msg.Type, msg.Session.ID, msg.Session.NodeID)
				continue
			}
			m.startSession(ctx, msg.Session)
		default:
			debugf(cfg, "terminal control ignored unknown message: %s", msg.Type)
		}
	}
}

func terminalControlURL(server, nodeID string) (string, error) {
	base, err := url.Parse(strings.TrimRight(server, "/") + terminalControlPath)
	if err != nil {
		return "", err
	}
	switch base.Scheme {
	case "https":
		base.Scheme = "wss"
	case "http":
		base.Scheme = "ws"
	default:
		return "", fmt.Errorf("unsupported terminal control server scheme: %s", base.Scheme)
	}
	q := base.Query()
	q.Set("node_id", nodeID)
	base.RawQuery = q.Encode()
	return base.String(), nil
}
