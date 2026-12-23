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

var (
	// errUnfit is a file this package does not read: it may be a key, it is
	// no regular file, or it is larger than what was asked for.
	errUnfit = errors.New("not a file to read")
	// errScanBudget ends the reading of a scan that has read maxScanBytes.
	errScanBudget = errors.New("the scan has read as much as it may")
)

// hostFiles is the only way this package opens a file below the directories
// of certificate managers and servers. Those directories hold private keys
// next to what is read here, under names and behind links nobody chose with
// this collector in mind, so every open goes through the same checks.
type hostFiles struct {
	root   string            // put in front of every path; tests only
	ctx    context.Context   // the cycle, checked before each file
	left   int64             // bytes the scan may still read
	opened func(path string) // tests see every file that is opened, by where its links lead
}

func newHostFiles(ctx context.Context, root string, opened func(string)) *hostFiles {
	return &hostFiles{root: root, ctx: ctx, left: maxScanBytes, opened: opened}
}

// keyName reports whether a file of this name can be a private key.
func keyName(base string) bool {
	base = strings.ToLower(base)
	return strings.Contains(base, "privkey") || strings.HasSuffix(base, ".key") ||
		(strings.Contains(base, "key") && strings.HasSuffix(base, ".pem"))
}

// open returns a regular file of at most limit bytes. Links are followed
// first, and the name they lead to decides whether the file may be a key. The
// open does not block on a pipe that somebody put in the file's place.
func (f *hostFiles) open(path string, limit int64) (io.ReadCloser, error) {
	if err := f.ctx.Err(); err != nil {
		return nil, err
	}
	if f.left <= 0 {
		return nil, errScanBudget
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(f.root, path))
	if err != nil {
		return nil, err
	}
	if keyName(filepath.Base(resolved)) {
		return nil, fmt.Errorf("open %s: %w", path, errUnfit)
	}
	file, err := os.OpenFile(resolved, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) // #nosec G304 -- public files of certificate managers and files a local server names, after the checks above
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Size() > limit) {
		err = fmt.Errorf("open %s: %w", path, errUnfit)
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if f.opened != nil {
		f.opened(resolved)
	}
	return &countedFile{File: file, files: f}, nil
}

// countedFile counts what is read against the scan's allowance.
type countedFile struct {
	*os.File
	files *hostFiles
}

func (s *countedFile) Read(p []byte) (int, error) {
	n, err := s.File.Read(p)
	if s.files.left -= int64(n); s.files.left < 0 && err == nil {
		err = errScanBudget
	}
	return n, err
}

// read returns a whole file of at most limit bytes.
func (f *hostFiles) read(path string, limit int64) ([]byte, error) {
	file, err := f.open(path, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return raw, nil
}

// names lists a directory, at most maxDirEntries of it, in a fixed order. A
// directory that is not there has no names.
func (f *hostFiles) names(dir string) ([]fs.DirEntry, error) {
	if err := f.ctx.Err(); err != nil {
		return nil, err
	}
	d, err := os.Open(filepath.Join(f.root, dir)) // #nosec G304 -- lists a directory; files in it are opened by open
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	entries, err := d.ReadDir(maxDirEntries)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}

// glob lists the files a pattern names. Only the last element may hold a
// wildcard, which is all the layouts read here need, and it keeps the listing
// to one directory.
func (f *hostFiles) glob(pattern string) ([]string, error) {
	dir, base := filepath.Split(pattern)
	switch {
	case strings.ContainsAny(dir, `*?[\`):
		return nil, nil
	case !strings.ContainsAny(base, `*?[\`):
		return []string{pattern}, nil
	}
	entries, err := f.names(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if ok, _ := filepath.Match(base, e.Name()); ok && !e.IsDir() && len(out) < maxGlobMatches {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out, nil
}

// absent reports that a file is not there or is not one to read, which is a
// fact about the host. Any other error means the host could not be looked at.
func absent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, errUnfit)
}
