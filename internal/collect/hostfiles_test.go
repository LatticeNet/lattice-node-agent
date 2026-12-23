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

// The opener is what stands between the collectors and the keys that live
// next to the files they read.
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
	for name, want := range map[string]error{
		"/etc/x/site.conf": nil, "/etc/x/link.conf": nil,
		"/etc/x/site.key": errUnfit, "/etc/x/innocent.pem": errUnfit, "/etc/x/large.conf": errUnfit, "/etc/x/dir.conf": errUnfit, "/etc/x/pipe.conf": errUnfit,
		"/etc/x/none.conf": fs.ErrNotExist,
	} {
		if name == "/etc/x/pipe.conf" && !pipe {
			continue
		}
		done := make(chan error, 1)
		go func() {
			_, err := files.read(name, 1024)
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, want) || (want == nil && err != nil) {
				t.Errorf("%s: %v, want %v", name, err, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the open waits for somebody to write", name)
		}
	}
	if _, err := files.read("/etc/x/loop.conf", 1024); err == nil || absent(err) {
		t.Errorf("a link to itself: %v, want a failure of the scan", err)
	}
	if fmt.Sprint(opened) != "[site.conf site.conf]" && fmt.Sprint(opened) != "[site.conf]" {
		t.Errorf("opened %v", opened)
	}

	// A scan reads so much and no more, and nothing once its cycle is over.
	files.left = 20
	if _, err := files.read("/etc/x/site.conf", 1024); err != nil {
		t.Errorf("within the allowance: %v", err)
	}
	if _, err := files.read("/etc/x/site.conf", 1024); !errors.Is(err, errScanBudget) && err != nil {
		t.Errorf("at the allowance: %v", err)
	}
	before := len(opened)
	if _, err := files.read("/etc/x/site.conf", 1024); !errors.Is(err, errScanBudget) || len(opened) != before {
		t.Errorf("past the allowance: %v, and %d more files opened", err, len(opened)-before)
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
	if got, err := files.glob("/etc/many/*.conf"); err != nil || len(got) != maxGlobMatches || got[0] != "/etc/many/0000.conf" {
		t.Errorf("%d matches, first %v, err %v", len(got), got[:min(len(got), 1)], err)
	}
	if got, _ := files.glob("/etc/*/deep.conf"); len(got) != 0 {
		t.Errorf("a wildcard in a directory: %v", got)
	}
	if got, err := files.glob("/etc/nowhere/*.conf"); err != nil || len(got) != 0 {
		t.Errorf("a directory that is not there: %v, %v", got, err)
	}
}

// What the forwarders' patterns find goes through the same opener.
func TestFrontsDoNotReadWhateverAPatternFinds(t *testing.T) {
	h := newHost(t)
	h.files["/etc/nginx/sites-enabled/site"] = "server { listen 80; }\n"
	h.files["/etc/nginx/sites-enabled/site.key"] = secretMarker
	h.sync()
	if err := os.Symlink("site.key", filepath.Join(h.etc, "/etc/nginx/sites-enabled/innocent")); err != nil {
		t.Fatal(err)
	}
	var opened []string
	files := newHostFiles(context.Background(), h.etc, func(path string) { opened = append(opened, filepath.Base(path)) })
	if got := (FrontConfigs{}).read(files, nginxConfigGlobs); len(got) != 1 || fmt.Sprint(opened) != "[site]" {
		t.Errorf("read %d files, opened %v", len(got), opened)
	}
}

func TestAScanStopsAtWhatItCannotLookAt(t *testing.T) {
	lineage := func(t *testing.T) *certHost {
		h := newCertHost(t)
		h.certbot("site.example.net", issue(t, issuedAt, "site.example.net"), "nginx")
		h.acme("dns.example.org_ecc", issue(t, issuedAt, "dns.example.org"), "dns_cf")
		h.serveTLS(h.unit("nginx.service", "/usr/sbin/nginx"), issue(t, issuedAt, "other.example.net"))
		h.file("/etc/nginx/nginx.conf", "http { include conf.d/*.conf; }\n")
		return h
	}
	locked := func(t *testing.T, h *certHost, path string) {
		t.Helper()
		if os.Getuid() == 0 {
			t.Skip("root reads everything")
		}
		full := filepath.Join(h.root, path)
		if err := os.Chmod(full, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(full, 0o755) })
		if batch, err := h.collect(scanTime); err == nil {
			t.Errorf("the scan reported %d lineages as if it had seen everything", len(batch.Entities))
		}
	}
	t.Run("a store", func(t *testing.T) { h := lineage(t); locked(t, h, certbotLiveDir) })
	t.Run("the directory of one lineage", func(t *testing.T) { h := lineage(t); locked(t, h, acmeHomeDir+"/dns.example.org_ecc") })
	t.Run("the settings of one lineage", func(t *testing.T) {
		h := lineage(t)
		locked(t, h, certbotRenewalDir+"/site.example.net.conf")
	})
	t.Run("a configuration file", func(t *testing.T) { h := lineage(t); locked(t, h, "/etc/nginx/nginx.conf") })
	t.Run("a configuration directory", func(t *testing.T) {
		h := lineage(t)
		h.file("/etc/nginx/conf.d/a.conf", "")
		locked(t, h, "/etc/nginx/conf.d")
	})

	t.Run("a pipe where a configuration is expected", func(t *testing.T) {
		h := lineage(t)
		h.file("/etc/nginx/conf.d/a.conf", "")
		if err := syscall.Mkfifo(filepath.Join(h.root, "/etc/nginx/conf.d/pipe.conf"), 0o644); err != nil {
			t.Skip(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := h.collect(scanTime)
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("a pipe is not a file to read, and no failure either: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("the scan waits for somebody to write into a pipe")
		}
	})
	t.Run("more configuration than a scan may read", func(t *testing.T) {
		h := lineage(t)
		for i := range 60 {
			h.file(fmt.Sprintf("/etc/nginx/conf.d/%03d.conf", i), strings.Repeat("# filler\n", 1<<20/9))
		}
		if _, err := h.collect(scanTime); err != nil {
			t.Fatal(err)
		}
		read := 0
		for _, path := range h.opened {
			if strings.HasSuffix(filepath.Dir(path), "conf.d") {
				read++
			}
		}
		if read > maxScanBytes>>20+1 {
			t.Errorf("%d MiB of configuration read in one scan", read)
		}
	})
	t.Run("the cycle is over", func(t *testing.T) {
		h := lineage(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := h.certs.Collect(ctx, "node-1", scanTime, NewCommandCache(h.command)); !errors.Is(err, context.Canceled) || len(h.opened) != 0 {
			t.Errorf("err %v, %d files opened after the deadline", err, len(h.opened))
		}
	})
}
