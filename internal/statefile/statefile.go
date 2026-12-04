// Package statefile reads and writes the agent's small local state files:
// the canonical node ID, the persisted fallback control-plane URLs and the
// seal key. Each write lands whole or not at all, so a crash or a power cut
// mid-write never leaves a torn file that the next start would misread.
package statefile

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// WriteAtomic writes data to path through a temporary file in the same
// directory: written, chmod'ed to perm, synced, then renamed over path. The
// directory is created 0700 when missing and synced after the rename where
// the platform allows it.
func WriteAtomic(path string, data []byte, perm fs.FileMode) error {
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) } // #nosec G703 -- tmpName is a CreateTemp file inside dir
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil { // #nosec G703 -- tmpName is a CreateTemp file inside dir
		cleanup()
		return err
	}
	if d, err := os.Open(dir); err == nil { // #nosec G304 -- dir is the parent of the caller's own state file
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ReadBounded reads at most limit bytes of path and refuses a longer file.
func ReadBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is over the %d byte bound", path, limit)
	}
	return raw, nil
}
