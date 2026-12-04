package hostfacts

import (
	"os"
	"strings"
	"sync"

	"github.com/LatticeNet/lattice-sdk/model"
)

// Edge and IoT readiness facts: which init system supervises the agent and
// whether the root filesystem sits on flash. Both decide how a plan may treat
// the node (an OpenWrt router has procd and a few MB of overlay that wear out
// under a chatty journal). Neither changes while the agent runs, so they are
// read once per process.

var (
	edgeOnce  sync.Once
	edgeInit  string
	edgeFlash bool
)

func edgeFacts(goos, virtualization string) (string, bool) {
	edgeOnce.Do(func() {
		edgeInit = detectInitSystem(goos, osProbe{})
		edgeFlash = goos == "linux" && detectFlashStorage(readFile("/proc/mounts"), readFile("/proc/mtd"), isContainer(virtualization))
	})
	return edgeInit, edgeFlash
}

// probe is the filesystem view detectInitSystem reads, injected for tests.
type probe interface {
	exists(path string) bool
	read(path string) string
}

type osProbe struct{}

func (osProbe) exists(path string) bool { _, err := os.Stat(path); return err == nil }
func (osProbe) read(path string) string { return readFile(path) }

// detectInitSystem names the init system: launchd on macOS; on Linux
// systemd when /run/systemd/system exists (sd_booted's own test), procd on
// OpenWrt (PID 1 is procd, or procd with /etc/openwrt_release), OpenRC when
// its runtime directory exists. Anything else, a container's PID 1
// included, is none.
func detectInitSystem(goos string, p probe) string {
	switch goos {
	case "darwin":
		return model.InitSystemLaunchd
	case "linux":
	default:
		return model.InitSystemNone
	}
	if p.exists("/run/systemd/system") {
		return model.InitSystemSystemd
	}
	comm := strings.TrimSpace(p.read("/proc/1/comm"))
	if comm == "procd" || (p.exists("/sbin/procd") && p.exists("/etc/openwrt_release")) {
		return model.InitSystemProcd
	}
	if p.exists("/run/openrc") || (comm == "init" && p.exists("/sbin/openrc")) {
		return model.InitSystemOpenRC
	}
	return model.InitSystemNone
}

// flashRootFS are root filesystem types that only flash-backed systems use
// for /: OpenWrt's overlay on squashfs, and the raw-NAND/NOR filesystems.
var flashRootFS = map[string]bool{"overlay": true, "ubifs": true, "jffs2": true, "squashfs": true}

// detectFlashStorage reports whether the root filesystem is flash: its type
// is one of flashRootFS, its device is an SD/eMMC card (mmcblk) or an MTD
// partition, or the kernel lists MTD partitions at all. An overlay root
// inside a container is the container runtime's, not flash, so it does not
// count there.
func detectFlashStorage(mounts, mtd string, container bool) bool {
	device, fstype := rootMount(mounts)
	if fstype != "" && flashRootFS[fstype] && !(container && fstype == "overlay") {
		return true
	}
	if strings.Contains(device, "mmcblk") || strings.HasPrefix(device, "/dev/mtdblock") || strings.HasPrefix(device, "mtd:") || strings.HasPrefix(device, "ubi") {
		return true
	}
	if container {
		return false
	}
	for _, line := range strings.Split(mtd, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "mtd") {
			return true
		}
	}
	return false
}

// rootMount returns the device and type of the mount on /, the last one
// listed winning, as the kernel stacks them.
func rootMount(mounts string) (device, fstype string) {
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "/" {
			continue
		}
		if fields[2] == "rootfs" {
			// The initramfs placeholder that precedes the real root.
			continue
		}
		device, fstype = fields[0], fields[2]
	}
	return device, fstype
}

func isContainer(virtualization string) bool {
	switch virtualization {
	case "", "unknown", "vm":
		return false
	}
	return true
}
