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

// A node is frozen by hand while a file named freeze exists in the agent's
// home or in the directory of the running binary: the agent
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

// freezeSwitch looks for the freeze file. It is safe for concurrent use.
type freezeSwitch struct {
	paths []string
	last  atomic.Bool
}

// newFreezeSwitch looks in the agent's home (LATTICE_HOME, or the installer's
// default) and beside executable, the running binary; empty means unknown.
// Without LATTICE_HOME the second place is what finds a home elsewhere.
func newFreezeSwitch(home, executable string) *freezeSwitch {
	if home = strings.TrimSpace(home); home == "" {
		home = defaultHome
	}
	paths := []string{filepath.Join(home, freezeFileName)}
	if executable != "" {
		if beside := filepath.Join(filepath.Dir(executable), freezeFileName); beside != paths[0] {
			paths = append(paths, beside)
		}
	}
	return &freezeSwitch{paths: paths}
}

// frozen looks for the file now, and logs each change once. A file the agent
// cannot look for counts as present: the operator's switch must not fail
// silently.
func (f *freezeSwitch) frozen() bool {
	found, lookErr := "", error(nil)
	for _, path := range f.paths {
		_, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			continue
		}
		found, lookErr = path, err
		break
	}
	now := found != ""
	if f.last.Swap(now) != now {
		switch {
		case !now:
			log.Printf("freeze: no file at %s; tasks, scripts and terminals may start again", strings.Join(f.paths, " or "))
		case lookErr != nil:
			log.Printf("freeze: cannot look for %s (%v); treating the node as frozen", found, lookErr)
		default:
			log.Printf("freeze: %s exists; starting no task, script or terminal", found)
		}
	}
	return now
}

// frozen reports whether the node is frozen right now. A config without a
// switch, as tests build it, is never frozen.
func (cfg agentConfig) frozen() bool {
	return cfg.Freeze != nil && cfg.Freeze.frozen()
}
