package metrics

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
)

var realBlockFSTypes = map[string]bool{
	"ext4":     true,
	"ext3":     true,
	"ext2":     true,
	"xfs":      true,
	"btrfs":    true,
	"zfs":      true,
	"f2fs":     true,
	"apfs":     true,
	"hfs":      true,
	"exfat":    true,
	"vfat":     true,
	"ntfs":     true,
	"ntfs3":    true,
	"bcachefs": true,
	"ubifs":    true,
	"jffs2":    true,
}

// collectDiskMounts enumerates real block-backed mounts from /proc/mounts on
// Linux (or "/" + "/Volumes/*" on macOS), deduplicating bind mounts on the same
// underlying block device while keeping "/" as Role="system" and distinct
// mounted volumes as Role="attached".
func collectDiskMounts() []model.DiskMount {
	if raw, err := os.ReadFile("/proc/mounts"); err == nil && len(raw) > 0 {
		mounts := parseProcMounts(string(raw), readDisk)
		if len(mounts) > 0 {
			return mounts
		}
	}
	var out []model.DiskMount
	if used, total := readDisk("/"); total > 0 {
		out = append(out, model.DiskMount{
			MountPoint: "/",
			Role:       "system",
			UsedBytes:  used,
			TotalBytes: total,
		})
	}
	if entries, err := os.ReadDir("/Volumes"); err == nil {
		for _, e := range entries {
			mp := filepath.Join("/Volumes", e.Name())
			info, lerr := os.Lstat(mp)
			if lerr != nil || info.Mode()&os.ModeSymlink != 0 {
				continue // skip "Macintosh HD -> /" symlink
			}
			used, total := readDisk(mp)
			if total == 0 {
				continue
			}
			out = append(out, model.DiskMount{
				MountPoint: mp,
				Role:       "attached",
				UsedBytes:  used,
				TotalBytes: total,
			})
			if len(out) >= 12 {
				break
			}
		}
	}
	return out
}

func parseProcMounts(raw string, statFn func(string) (uint64, uint64)) []model.DiskMount {
	type candidate struct {
		device string
		mount  string
		fsType string
		ro     bool
	}
	var cands []candidate
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		dev := fields[0]
		mp := unescapeMountPath(fields[1])
		fs := fields[2]
		opts := fields[3]
		if !isRealBlockMount(dev, mp, fs) {
			continue
		}
		ro := false
		for _, opt := range strings.Split(opts, ",") {
			if opt == "ro" {
				ro = true
				break
			}
		}
		cands = append(cands, candidate{device: dev, mount: mp, fsType: fs, ro: ro})
	}

	// Sort so "/" comes first, then shortest mount paths first so bind-mounts of
	// a device do not shadow its primary mountpoint.
	sort.Slice(cands, func(i, j int) bool {
		if (cands[i].mount == "/") != (cands[j].mount == "/") {
			return cands[i].mount == "/"
		}
		if len(cands[i].mount) != len(cands[j].mount) {
			return len(cands[i].mount) < len(cands[j].mount)
		}
		return cands[i].mount < cands[j].mount
	})

	seenDevice := map[string]bool{}
	var out []model.DiskMount
	for _, c := range cands {
		if c.device != "" && c.fsType != "btrfs" && c.fsType != "zfs" {
			if seenDevice[c.device] {
				continue
			}
			seenDevice[c.device] = true
		}
		used, total := statFn(c.mount)
		if total < 64*1024*1024 { // ignore tiny EFI/boot stubs < 64 MiB unless it's "/"
			if c.mount != "/" {
				continue
			}
		}
		role := "attached"
		if c.mount == "/" {
			role = "system"
		}
		out = append(out, model.DiskMount{
			MountPoint: c.mount,
			Device:     c.device,
			FSType:     c.fsType,
			Role:       role,
			UsedBytes:  used,
			TotalBytes: total,
			ReadOnly:   c.ro,
		})
		if len(out) >= 12 {
			break
		}
	}
	return out
}

func isRealBlockMount(dev, mp, fs string) bool {
	if mp == "/boot/efi" || strings.HasPrefix(mp, "/snap/") || strings.HasPrefix(mp, "/var/lib/docker/") || strings.HasPrefix(mp, "/var/lib/containers/") || strings.HasPrefix(mp, "/run/") || strings.HasPrefix(mp, "/proc") || strings.HasPrefix(mp, "/sys") || strings.HasPrefix(mp, "/dev/") {
		return false
	}
	if strings.HasPrefix(dev, "/dev/loop") {
		return false
	}
	if mp == "/" {
		return true
	}
	if !realBlockFSTypes[fs] {
		return false
	}
	return strings.HasPrefix(dev, "/dev/") || fs == "zfs"
}

func unescapeMountPath(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}
