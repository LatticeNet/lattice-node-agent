package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestANameThatCanBeAKeyIsNotOpened(t *testing.T) {
	for name, key := range map[string]bool{
		"privkey.pem": true, "privkey1.pem": true, "site.key": true, "SITE.KEY": true, "site-key.pem": true, "key.pem": true,
		"cert.pem": false, "fullchain.pem": false, "site.cer": false, "site.crt": false, "keystone.conf": false, "nginx.conf": false,
	} {
		if keyName(name) != key {
			t.Errorf("%s: key %v", name, !key)
		}
	}
}

// The opener is what stands between the collectors and what lives next to the
// files they read.
func TestTheOpenerReadsRegularPublicFilesOnly(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("/etc/x/site.conf", "listen 443;\n")
	write("/etc/x/site.key", secretMarker)
	write("/etc/x/large.conf", strings.Repeat("x", 4096))
	for link, target := range map[string]string{"/etc/x/innocent.pem": "site.key", "/etc/x/link.conf": "site.conf", "/etc/x/loop.conf": "loop.conf"} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "/etc/x/dir.conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	pipe := syscall.Mkfifo(filepath.Join(root, "/etc/x/pipe.conf"), 0o644) == nil

	var opened []string
	files := newHostFiles(context.Background(), root, func(path string) { opened = append(opened, filepath.Base(path)) })
	// within runs what must not wait: a pipe blocks whoever opens it the
	// usual way.
	within := func(name string, do func() error) error {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- do() }()
		select {
		case err := <-done:
			return err
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the open waits for somebody to write", name)
			return nil
		}
	}
	for name, want := range map[string]error{
		"/etc/x/site.conf": nil, "/etc/x/link.conf": nil,
		"/etc/x/site.key": errUnfit, "/etc/x/innocent.pem": errUnfit, "/etc/x/large.conf": errUnfit, "/etc/x/dir.conf": errUnfit, "/etc/x/pipe.conf": errUnfit,
		"/etc/x/none.conf": fs.ErrNotExist,
	} {
		if name == "/etc/x/pipe.conf" && !pipe {
			continue
		}
		err := within(name, func() error { _, err := files.read(name, 1024); return err })
		if !errors.Is(err, want) || (want == nil && err != nil) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}
	if _, err := files.read("/etc/x/loop.conf", 1024); err == nil {
		t.Error("a link to itself was read")
	}
	if fmt.Sprint(opened) != "[site.conf site.conf]" {
		t.Errorf("opened %v", opened)
	}

	// A directory is listed only when it is one.
	if pipe {
		if err := within("a pipe for a directory", func() error { _, err := files.names("/etc/x/pipe.conf"); return err }); err == nil {
			t.Error("a pipe was listed as a directory")
		}
	}
	if _, err := files.names("/etc/x/site.conf"); err == nil {
		t.Error("a file was listed as a directory")
	}
	if got, err := files.names("/etc/nowhere"); err != nil || len(got) != 0 {
		t.Errorf("a directory that is not there: %v, %v", got, err)
	}

	// A scan reads so much and no more, and nothing once its cycle is over.
	files.left = 20
	before := len(opened)
	if _, err := files.read("/etc/x/site.conf", 1024); err != nil {
		t.Errorf("within the allowance: %v", err)
	}
	if _, err := files.read("/etc/x/site.conf", 1024); !errors.Is(err, errUnfit) || len(opened) != before+1 {
		t.Errorf("past the allowance: %v, %d files opened", err, len(opened)-before)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := newHostFiles(ctx, root, nil).read("/etc/x/site.conf", 1024); !errors.Is(err, context.Canceled) {
		t.Errorf("after the cycle: %v", err)
	}

	// A pattern names files of one directory, and not more of them than a
	// scan can read.
	for i := range maxGlobMatches + 50 {
		write(fmt.Sprintf("/etc/many/%04d.conf", i), "x")
	}
	write("/etc/many/sub/deep.conf", "x")
	if got, err := files.glob("/etc/many/*.conf"); !errors.Is(err, errGlobCut) || len(got) != maxGlobMatches || got[0] != "/etc/many/0000.conf" {
		t.Errorf("%d matches, first %v, err %v", len(got), got[:min(len(got), 1)], err)
	}
	if got, _ := files.glob("/etc/*/deep.conf"); len(got) != 0 {
		t.Errorf("a wildcard in a directory: %v", got)
	}
}

// What the forwarders' patterns find goes through the same opener.
func TestFrontsDoNotReadWhateverAPatternFinds(t *testing.T) {
	h := newHost(t)
	h.files["/etc/nginx/sites-enabled/site"] = "server { listen 80; }\n"
	h.files["/etc/nginx/sites-enabled/site.key"] = secretMarker
	h.files["/proc/123/environ"] = secretMarker
	h.sync()
	if err := os.Symlink(filepath.Join(h.etc, "proc/123/environ"), filepath.Join(h.etc, "etc/nginx/sites-enabled/config")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("site.key", filepath.Join(h.etc, "/etc/nginx/sites-enabled/innocent")); err != nil {
		t.Fatal(err)
	}
	var opened []string
	files := newHostFiles(context.Background(), h.etc, func(path string) { opened = append(opened, filepath.Base(path)) })
	n, complete := (FrontConfigs{}).read(files, nginxConfigGlobs, func([]byte) bool { return true })
	if complete || n != 1 || fmt.Sprint(opened) != "[site]" {
		t.Errorf("read %d files, complete %v, opened %v", n, complete, opened)
	}
}
