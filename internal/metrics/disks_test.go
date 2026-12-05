package metrics

import "testing"

func TestParseProcMountsSeparatesSystemAndAttachedAndDedupesBindMounts(t *testing.T) {
	mounts := `
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
/dev/vda1 / ext4 rw,relatime 0 0
/dev/vda1 /var/lib/docker/overlay2 ext4 rw,relatime 0 0
/dev/vda1 /mnt/bind-copy ext4 rw,relatime 0 0
/dev/vdb1 /opt/lattice xfs rw,noatime 0 0
/dev/loop0 /snap/core20/1 squashfs ro,nodev 0 0
tmpfs /run tmpfs rw,nosuid 0 0
`
	sizes := map[string][2]uint64{
		"/":              {10 * 1024 * 1024 * 1024, 40 * 1024 * 1024 * 1024},
		"/opt/lattice":   {25 * 1024 * 1024 * 1024, 100 * 1024 * 1024 * 1024},
		"/mnt/bind-copy": {10 * 1024 * 1024 * 1024, 40 * 1024 * 1024 * 1024},
	}
	got := parseProcMounts(mounts, func(mp string) (uint64, uint64) {
		v := sizes[mp]
		return v[0], v[1]
	})
	if len(got) != 2 {
		t.Fatalf("expected 2 real block mounts, got %d: %+v", len(got), got)
	}
	if got[0].MountPoint != "/" || got[0].Role != "system" {
		t.Fatalf("expected / as system disk first, got %+v", got[0])
	}
	if got[1].MountPoint != "/opt/lattice" || got[1].Role != "attached" || got[1].FSType != "xfs" {
		t.Fatalf("expected /opt/lattice as attached xfs disk, got %+v", got[1])
	}
}
