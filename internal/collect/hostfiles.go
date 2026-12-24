package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

const (
	// maxScanBytes is what one scan may read from certificate and
	// configuration files together.
	maxScanBytes = 32 << 20
	// maxDirEntries is how many names of one directory are looked at.
	maxDirEntries = 4096
	// maxGlobMatches is how many files one pattern may name.
	maxGlobMatches = 256
)

// errUnfit is a file this package does not read: it may be a key, it is no
// regular file, or it is larger than what was asked for.
var errUnfit = errors.New("not a file to read")

// hostFiles is the only way this package opens a file below the directories
// of certificate managers and servers. Those directories hold private keys
// next to what is read here, so every open goes through the same checks.
type hostFiles struct {
	root   string            // put in front of every path; tests only
	ctx    context.Context   // the cycle, checked before each file
	left   int64             // bytes the scan may still read
	opened func(path string) // tests see every file that is opened, by where its links lead
}

func newHostFiles(ctx context.Context, root string, opened func(string)) *hostFiles {
	if resolved, err := filepath.EvalSymlinks(root); root != "" && err == nil {
		root = resolved
	}
	return &hostFiles{root: root, ctx: ctx, left: maxScanBytes, opened: opened}
}

// keyName reports whether a file of this name can be a private key.
func keyName(base string) bool {
	base = strings.ToLower(base)
	return strings.Contains(base, "privkey") || strings.HasSuffix(base, ".key") ||
		(strings.Contains(base, "key") && strings.HasSuffix(base, ".pem"))
}

// resolve says where the links of a path lead.
func (f *hostFiles) resolve(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(filepath.Join(f.root, path))
	return strings.TrimPrefix(resolved, f.root), err
}

// open returns a regular file of at most limit bytes. Links are followed
// first, and the name they lead to decides whether the file may be a key.
// Whatever is no regular file is not opened at all: opening a pipe waits for
// a writer, and opening a device does what the device does.
func (f *hostFiles) open(path string, limit int64) (io.ReadCloser, error) {
	if err := f.ctx.Err(); err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(f.root, path))
	if err != nil {
		return nil, err
	}
	fits := func(info fs.FileInfo, err error) error {
		if err == nil && (!info.Mode().IsRegular() || info.Size() > limit || info.Size() > f.left) {
			err = fmt.Errorf("open %s: %w", path, errUnfit)
		}
		return err
	}
	// Procfs reports cmdline and environ as regular files of zero bytes.
	// A symlink under a configuration glob must not make them readable.
	if strings.HasPrefix(resolved, "/proc/") || strings.HasPrefix(strings.TrimPrefix(resolved, f.root), "/proc/") || keyName(filepath.Base(resolved)) {
		return nil, fmt.Errorf("open %s: %w", path, errUnfit)
	}
	if err := fits(os.Lstat(resolved)); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(resolved, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) // #nosec G304 -- public files of certificate managers and configuration files at fixed places, after the checks above
	if err != nil {
		return nil, err
	}
	if err := fits(file.Stat()); err != nil { // what is there now, not what was there a moment ago
		_ = file.Close()
		return nil, err
	}
	if f.opened != nil {
		f.opened(resolved)
	}
	return file, nil
}

// read returns a whole file of at most limit bytes.
func (f *hostFiles) read(path string, limit int64) ([]byte, error) {
	file, err := f.open(path, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, limit))
	f.left -= int64(len(raw))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return raw, nil
}

// names lists a directory, at most maxDirEntries of it, in a fixed order. A
// directory that is not there has no names. Anything else in its place is a
// failure, and is not opened: a pipe would wait for a writer.
func (f *hostFiles) names(dir string) ([]fs.DirEntry, error) {
	return f.list(dir, maxDirEntries)
}

func (f *hostFiles) list(dir string, limit int) ([]fs.DirEntry, error) {
	if err := f.ctx.Err(); err != nil {
		return nil, err
	}
	d, err := os.OpenFile(filepath.Join(f.root, dir), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0) // #nosec G304 -- lists a directory; files in it are opened by open
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	entries, err := d.ReadDir(limit)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}

var errGlobCut = errors.New("configuration listing truncated")

// glob lists the files a pattern names. Only the last element may hold a
// wildcard, which keeps the listing to one directory.
func (f *hostFiles) glob(pattern string) ([]string, error) {
	dir, base := filepath.Split(pattern)
	switch {
	case strings.ContainsAny(dir, `*?[\`):
		return nil, nil
	case !strings.ContainsAny(base, `*?[\`):
		// Missing optional files are normal. A broken link or a file lost
		// after listing, on the other hand, makes the scan incomplete.
		if _, err := os.Lstat(filepath.Join(f.root, pattern)); errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		return []string{pattern}, nil
	}
	entries, err := f.list(dir, maxDirEntries+1)
	if err != nil {
		return nil, err
	}
	if len(entries) > maxDirEntries {
		entries, err = entries[:maxDirEntries], errGlobCut
	}
	var out []string
	for _, e := range entries {
		if ok, _ := filepath.Match(base, e.Name()); ok && !e.IsDir() {
			if len(out) == maxGlobMatches {
				return out, errGlobCut
			}
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out, err
}
