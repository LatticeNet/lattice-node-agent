package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
)

// The node's own level (LATTICE_LEVEL) decides what the agent reports and
// which orders it takes. It is read once at start and only takes away:
// applyLevel runs after every flag is parsed, and what the server sends goes
// through allowedAgentConfig before anything reads it. model.AgentWithheldAt
// is the one list both the gates below and the report to the server use.

const levelEnv = "LATTICE_LEVEL"

// parseLevel reads a LATTICE_LEVEL value. Unset means open. Any value that is
// not a level is an error, so a typo cannot leave a node more open than its
// operator meant.
func parseLevel(raw string) (string, error) {
	switch strings.TrimSpace(raw) {
	case "", model.AgentLevelOpen:
		return model.AgentLevelOpen, nil
	case model.AgentLevelObserve:
		return model.AgentLevelObserve, nil
	case model.AgentLevelPrivate:
		return model.AgentLevelPrivate, nil
	}
	return "", fmt.Errorf("%s=%q is not a level: use %s, %s or %s (unset means %s)", levelEnv, raw,
		model.AgentLevelOpen, model.AgentLevelObserve, model.AgentLevelPrivate, model.AgentLevelOpen)
}

// withholds reports whether the node's level takes item, a
// model.AgentWithheld* name, away.
func (cfg agentConfig) withholds(item string) bool {
	return slices.Contains(model.AgentWithheldAt(cfg.Level), item)
}

// applyLevel sets every flag the level overrides. It must run before the
// launch-time settings are snapshotted and before anything is started.
func applyLevel(cfg *agentConfig) {
	if cfg.withholds(model.AgentWithheldTasks) {
		cfg.NoExec = true
		cfg.AllowExec = false
		cfg.AllowRoot = false
	}
	if cfg.withholds(model.AgentWithheldTerminal) {
		cfg.AllowTerminal = false
	}
	if cfg.withholds(model.AgentWithheldBeacon) {
		cfg.NoBeacon = true
	}
	if cfg.withholds(model.AgentWithheldPrefetch) {
		cfg.NoPrefetch = true
	}
	if cfg.withholds(model.AgentWithheldLogSources) {
		cfg.NoLogTail = true
	}
	if cfg.withholds(model.AgentWithheldFallbacks) {
		cfg.AcceptPushedFallbacks = false
	}
	if cfg.Level == model.AgentLevelPrivate {
		// The only names a private node looks up are those of its servers.
		cfg.WGReresolveInterval = 0
	}
	if cfg.withholds(model.AgentWithheldIPScript) {
		cfg.ipScript = ""
		if isIPModeScript(cfg.IPMode) {
			cfg.IPMode = model.NodeIPModeAuto
		}
	}
}

func isIPModeScript(mode string) bool {
	return strings.EqualFold(strings.TrimSpace(mode), model.NodeIPModeScript)
}

// allowedAgentConfig is remote without the settings the node's level does not
// take from the server.
func (cfg agentConfig) allowedAgentConfig(remote model.AgentConfig) model.AgentConfig {
	if cfg.withholds(model.AgentWithheldDebug) {
		remote.Debug = model.AgentDebugConfig{}
	}
	if cfg.withholds(model.AgentWithheldTerminal) {
		remote.TerminalTransport = ""
	}
	if cfg.withholds(model.AgentWithheldFallbacks) {
		remote.FallbackServers = nil
	}
	if remote.IPConfig != nil {
		if cfg.withholds(model.AgentWithheldIPScript) && isIPModeScript(remote.IPConfig.Mode) {
			remote.IPConfig = nil
		} else if cfg.withholds(model.AgentWithheldIPResolvers) {
			ipc := *remote.IPConfig
			ipc.Script = ""
			ipc.Resolvers = splitComma(cfg.startupIPResolvers)
			remote.IPConfig = &ipc
		}
	}
	return remote
}

// addLevelReport puts model.AgentLevelReport on a hello or heartbeat body, as
// top-level keys. Older servers ignore them.
func addLevelReport(payload map[string]any, cfg agentConfig) {
	level := cfg.Level
	if level == "" {
		level = model.AgentLevelOpen
	}
	payload["level"] = level
	if withheld := model.AgentWithheldAt(level); len(withheld) > 0 {
		payload["withheld"] = withheld
	}
	if cfg.frozen() {
		payload["frozen"] = true
	}
}
