package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"path/filepath"
	"strings"
	"sync"

	"github.com/LatticeNet/lattice-node-agent/internal/statefile"
	sdkid "github.com/LatticeNet/lattice-sdk/id"
)

// Canonical node ID adoption. When the control plane rekeys a legacy node ID
// to its canonical node_<base32> form it says so in the agent config; the
// agent writes the new ID to <stateDir>/canonical-node-id and uses it for
// every later request. On the next start the file wins over -node-id, so the
// unit and env file written at enrollment never need editing. The token
// does not change: the server keeps it on the rekeyed node.

const (
	canonicalNodeIDFile    = "canonical-node-id"
	maxCanonicalNodeIDFile = 256
)

// agentStateDir is where the agent keeps its small local state files: the
// log state directory the installer sets, or nothing for a manual run.
func agentStateDir(cfg agentConfig) string {
	return strings.TrimSpace(cfg.LogStateDir)
}

// loadCanonicalNodeID returns the persisted canonical node ID, or "" when
// there is none. A file that does not hold a valid node ID is an error the
// caller logs; the flag's ID is used then.
func loadCanonicalNodeID(stateDir string) (string, error) {
	if stateDir == "" {
		return "", nil
	}
	raw, err := statefile.ReadBounded(filepath.Join(stateDir, canonicalNodeIDFile), maxCanonicalNodeIDFile)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(raw))
	if !sdkid.ValidNodeID(id) {
		return "", fmt.Errorf("%s does not hold a valid node id", canonicalNodeIDFile)
	}
	return id, nil
}

func saveCanonicalNodeID(stateDir, id string) error {
	return statefile.WriteAtomic(filepath.Join(stateDir, canonicalNodeIDFile), []byte(id+"\n"), 0o600)
}

// startupNodeID picks the node ID the agent starts with: the persisted
// canonical ID when there is a valid one, otherwise the flag's.
func startupNodeID(flagID, stateDir string) string {
	id, err := loadCanonicalNodeID(stateDir)
	if err != nil {
		log.Printf("warning: ignoring persisted canonical node id: %v", err)
		return flagID
	}
	if id == "" || id == flagID {
		return flagID
	}
	if flagID != "" {
		log.Printf("lattice-agent node id: using canonical %s from %s instead of -node-id %s", id, canonicalNodeIDFile, flagID)
	} else {
		log.Printf("lattice-agent node id: using canonical %s from %s", id, canonicalNodeIDFile)
	}
	return id
}

var (
	canonicalRefusedMu     sync.Mutex
	canonicalRefusedLogged string
)

func logCanonicalRefusal(id, format string, args ...any) {
	canonicalRefusedMu.Lock()
	same := id == canonicalRefusedLogged
	if !same {
		canonicalRefusedLogged = id
	}
	canonicalRefusedMu.Unlock()
	if same {
		return
	}
	log.Printf(format, args...)
}

// adoptCanonicalNodeID switches cfg to the canonical ID the server sent, if
// it differs and is valid, and persists it first: a node that switched in
// memory but could not persist would go back to the legacy ID on restart,
// so the switch is made only once the file is written. It reports whether
// the ID changed.
func adoptCanonicalNodeID(cfg *agentConfig, remote string) bool {
	remote = strings.TrimSpace(remote)
	if remote == "" || remote == cfg.NodeID {
		return false
	}
	if !sdkid.ValidNodeID(remote) {
		logCanonicalRefusal(remote, "warning: server sent canonical node id %q, which is not a valid node id; keeping %s", remote, cfg.NodeID)
		return false
	}
	if dir := agentStateDir(*cfg); dir != "" {
		if err := saveCanonicalNodeID(dir, remote); err != nil {
			logCanonicalRefusal(remote, "warning: canonical node id %s not adopted, it could not be persisted: %v", remote, err)
			return false
		}
	} else {
		log.Printf("warning: no state directory (-log-state-dir); canonical node id %s is used until this process exits", remote)
	}
	log.Printf("lattice-agent node id: %s -> canonical %s", cfg.NodeID, remote)
	cfg.NodeID = remote
	return true
}
