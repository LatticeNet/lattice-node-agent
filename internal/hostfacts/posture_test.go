package hostfacts

import "testing"

func TestParseHostUsersAndCPUExtended(t *testing.T) {
	passwd := `
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
deploy:x:1001:1001:Deploy:/home/deploy:/bin/zsh
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`
	group := `
root:x:0:
sudo:x:27:ubuntu
ubuntu:x:1000:
deploy:x:1001:
`
	users := parseHostUsers(passwd, group)
	if len(users) != 3 {
		t.Fatalf("expected 3 interactive login users, got %d: %+v", len(users), users)
	}
	if !users[0].Privileged || !users[1].Privileged || users[2].Privileged {
		t.Fatalf("unexpected privilege flags: %+v", users)
	}

	cpuinfo := `
processor	: 0
model name	: AMD EPYC 9654 96-Core Processor
cpu MHz		: 3550.125
bogomips	: 4800.00
flags		: fpu vme aes avx2 sha_ni hypervisor
`
	mhz, bogo, flags := parseCPUExtended(cpuinfo)
	if mhz < 3550 || bogo != 4800 || len(flags) != 3 {
		t.Fatalf("unexpected CPU extended parse: mhz=%v bogo=%v flags=%v", mhz, bogo, flags)
	}
}
