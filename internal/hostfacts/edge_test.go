package hostfacts

import (
	"runtime"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
)

type fakeProbe struct {
	paths map[string]bool
	files map[string]string
}

func (f fakeProbe) exists(path string) bool { return f.paths[path] || f.files[path] != "" }
func (f fakeProbe) read(path string) string { return f.files[path] }

func TestDetectInitSystem(t *testing.T) {
	for _, tc := range []struct {
		name string
		goos string
		p    fakeProbe
		want string
	}{
		{"macos", "darwin", fakeProbe{}, model.InitSystemLaunchd},
		{"freebsd", "freebsd", fakeProbe{}, model.InitSystemNone},
		{"systemd", "linux", fakeProbe{paths: map[string]bool{"/run/systemd/system": true}, files: map[string]string{"/proc/1/comm": "systemd\n"}}, model.InitSystemSystemd},
		{"openwrt pid1", "linux", fakeProbe{files: map[string]string{"/proc/1/comm": "procd\n"}}, model.InitSystemProcd},
		{"openwrt release", "linux", fakeProbe{paths: map[string]bool{"/sbin/procd": true, "/etc/openwrt_release": true}, files: map[string]string{"/proc/1/comm": "init\n"}}, model.InitSystemProcd},
		{"alpine openrc", "linux", fakeProbe{paths: map[string]bool{"/run/openrc": true}, files: map[string]string{"/proc/1/comm": "init\n"}}, model.InitSystemOpenRC},
		{"container", "linux", fakeProbe{files: map[string]string{"/proc/1/comm": "lattice-agent\n"}}, model.InitSystemNone},
	} {
		if got := detectInitSystem(tc.goos, tc.p); got != tc.want {
			t.Errorf("%s: detectInitSystem = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestDetectFlashStorage(t *testing.T) {
	const (
		openwrt = "/dev/root /rom squashfs ro 0 0\nproc /proc proc rw 0 0\noverlayfs:/overlay / overlay rw,lowerdir=/,upperdir=/overlay/upper 0 0\n"
		docker  = "overlay / overlay rw,lowerdir=/var/lib/docker/overlay2/l/X 0 0\n"
		pi      = "/dev/mmcblk0p2 / ext4 rw,noatime 0 0\n"
		vps     = "rootfs / rootfs rw 0 0\n/dev/vda1 / ext4 rw,relatime 0 0\n"
		ubi     = "ubi0:rootfs / ubifs rw 0 0\n"
		mtdList = "dev:    size   erasesize  name\nmtd0: 00040000 00010000 \"u-boot\"\n"
	)
	for _, tc := range []struct {
		name      string
		mounts    string
		mtd       string
		container bool
		want      bool
	}{
		{"openwrt overlay", openwrt, "", false, true},
		{"docker overlay is not flash", docker, "", true, false},
		{"raspberry pi sd card", pi, "", false, true},
		{"ubifs", ubi, "", false, true},
		{"vps disk", vps, "dev:    size   erasesize  name\n", false, false},
		{"mtd partitions", vps, mtdList, false, true},
		{"mtd ignored in container", vps, mtdList, true, false},
	} {
		if got := detectFlashStorage(tc.mounts, tc.mtd, tc.container); got != tc.want {
			t.Errorf("%s: detectFlashStorage = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCollectReportsInitSystem(t *testing.T) {
	facts := Collect()
	if facts.InitSystem == "" {
		t.Fatal("InitSystem must always be named, none included")
	}
	if runtime.GOOS == "darwin" && facts.InitSystem != model.InitSystemLaunchd {
		t.Fatalf("darwin InitSystem = %q", facts.InitSystem)
	}
}
