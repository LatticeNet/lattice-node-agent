package main

import (
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// A node is frozen by hand while the file <home>/freeze exists: the agent
// starts no task, discovery script or terminal, closes the open terminals and
// goes on reporting. Only the file's presence counts, never its content. The
// agent looks before every start, so neither the freeze nor its end needs a
// restart. A task that is already running finishes, and what runs on the node
// outside the agent, revert timers included, is not touched.

const (
	freezeFileName = "freeze"
	// defaultHome is the installer's LATTICE_HOME default.
	defaultHome = "/opt/lattice"
	// freezeWatchInterval is how often an open terminal looks for the file.
	freezeWatchInterval = time.Second
)

var errNodeFrozen = errors.New("the node is frozen by its operator")

// freezeSwitch reads the freeze file. It is safe for concurrent use.
type freezeSwitch struct {
	path string
	last atomic.Bool
}

// newFreezeSwitch watches the freeze file of the agent's home: LATTICE_HOME,
// or the installer's default.
func newFreezeSwitch(home string) *freezeSwitch {
	if home = strings.TrimSpace(home); home == "" {
		home = defaultHome
	}
	return &freezeSwitch{path: filepath.Join(home, freezeFileName)}
}

// frozen looks for the file now, and logs each change once. A file the agent
// cannot look for counts as present: the operator's switch must not fail
// silently.
func (f *freezeSwitch) frozen() bool {
	_, err := os.Lstat(f.path)
	absent := errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
	now := !absent
	if f.last.Swap(now) != now {
		switch {
		case !now:
			log.Printf("freeze: %s is gone; tasks, scripts and terminals may start again", f.path)
		case err != nil:
			log.Printf("freeze: cannot look for %s (%v); treating the node as frozen", f.path, err)
		default:
			log.Printf("freeze: %s exists; starting no task, script or terminal", f.path)
		}
	}
	return now
}

// frozen reports whether the node is frozen right now. A config without a
// switch, as tests build it, is never frozen.
func (cfg agentConfig) frozen() bool {
	return cfg.Freeze != nil && cfg.Freeze.frozen()
}
