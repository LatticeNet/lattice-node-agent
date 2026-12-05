package hostfacts

import (
	"sort"
	"strconv"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
)

var interestingCPUFlags = []string{"aes", "avx2", "avx512f", "sha_ni", "asimd", "pmull", "sha2", "crc32"}

func parseCPUExtended(cpuinfo string) (mhz, bogomips float64, flags []string) {
	seenFlags := map[string]bool{}
	for _, line := range strings.Split(cpuinfo, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch key {
		case "cpu mhz":
			if v, err := strconv.ParseFloat(val, 64); err == nil && v > mhz {
				mhz = v
			}
		case "bogomips":
			if v, err := strconv.ParseFloat(val, 64); err == nil && bogomips == 0 {
				bogomips = v
			}
		case "flags", "features":
			tokens := map[string]bool{}
			for _, f := range strings.Fields(strings.ToLower(val)) {
				tokens[f] = true
			}
			for _, want := range interestingCPUFlags {
				if tokens[want] {
					seenFlags[want] = true
				}
			}
		}
	}
	for _, want := range interestingCPUFlags {
		if seenFlags[want] {
			flags = append(flags, want)
		}
	}
	return mhz, bogomips, flags
}

var privGroupNames = map[string]bool{
	"sudo":   true,
	"wheel":  true,
	"admin":  true,
	"docker": true,
	"root":   true,
}

func parseHostUsers(passwdRaw, groupRaw string) []model.HostUserSummary {
	userGroups := map[string][]string{}
	gidToName := map[int]string{}
	for _, line := range strings.Split(groupRaw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		gname := strings.TrimSpace(parts[0])
		if gid, err := strconv.Atoi(strings.TrimSpace(parts[2])); err == nil {
			gidToName[gid] = gname
		}
		for _, member := range strings.Split(parts[3], ",") {
			m := strings.TrimSpace(member)
			if m != "" {
				userGroups[m] = append(userGroups[m], gname)
			}
		}
	}

	var out []model.HostUserSummary
	for _, line := range strings.Split(passwdRaw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		username := strings.TrimSpace(parts[0])
		uid, err := strconv.Atoi(strings.TrimSpace(parts[2]))
		if err != nil {
			continue
		}
		gid, _ := strconv.Atoi(strings.TrimSpace(parts[3]))
		home := strings.TrimSpace(parts[5])
		shell := strings.TrimSpace(parts[6])
		if !isInteractiveLoginShell(shell) && uid != 0 {
			continue
		}
		if strings.HasPrefix(username, "_") && uid < 500 {
			continue // macOS daemon accounts
		}
		gset := map[string]bool{}
		if primary := gidToName[gid]; primary != "" {
			gset[primary] = true
		}
		for _, g := range userGroups[username] {
			gset[g] = true
		}
		var groups []string
		priv := uid == 0
		for g := range gset {
			groups = append(groups, g)
			if privGroupNames[g] {
				priv = true
			}
		}
		sort.Strings(groups)
		out = append(out, model.HostUserSummary{
			Username:   username,
			UID:        uid,
			Home:       home,
			Shell:      shell,
			Groups:     groups,
			Privileged: priv,
		})
		if len(out) >= 32 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Privileged != out[j].Privileged {
			return out[i].Privileged
		}
		return out[i].UID < out[j].UID
	})
	return out
}

func isInteractiveLoginShell(shell string) bool {
	if shell == "" {
		return false
	}
	s := strings.ToLower(shell)
	if strings.HasSuffix(s, "/nologin") || strings.HasSuffix(s, "/false") || strings.HasSuffix(s, "/sync") || strings.HasSuffix(s, "/halt") || strings.HasSuffix(s, "/shutdown") {
		return false
	}
	return true
}

func parseSysctlBoolZeroMeansTrue(raw string) *bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	v := s == "0"
	return &v
}

func parseSysctlBoolOneMeansTrue(raw string) *bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	v := s == "1"
	return &v
}
