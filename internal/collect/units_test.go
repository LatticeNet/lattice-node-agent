package collect

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Check the wire keys independently of serviceState's JSON tags.
func collectUnitState(t *testing.T, h *host, at time.Time) map[string]any {
	t.Helper()
	cache := NewCommandCache(func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && args[0] == "show" {
			i := slices.Index(args, "-p")
			if i < 0 || i+1 >= len(args) || !slices.Contains(strings.Split(args[i+1], ","), "DropInPaths") {
				t.Fatalf("systemctl show missing DropInPaths: %v", args)
			}
		}
		return h.run(ctx, name, args...)
	})
	batch, err := h.units.Collect(t.Context(), "node-1", at, cache)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	for _, fact := range batch.Facts {
		if strings.Contains(string(fact.Value), "/systemd/") || strings.Contains(string(fact.Value), secretMarker) {
			t.Fatalf("%s leaked a path or private value: %s", fact.Key, fact.Value)
		}
		if fact.Key == "service.state" {
			if err := json.Unmarshal(fact.Value, &state); err != nil {
				t.Fatal(err)
			}
		}
	}
	if state == nil {
		t.Fatal("missing service.state")
	}
	return state
}

func TestUnitsCollectorTrialPaths(t *testing.T) {
	const installed = "/etc/systemd/system/demo.service"
	for _, tc := range []struct {
		name, fragment, dropIns string
		trial                   bool
	}{
		{"fragment", "/run/systemd/system/demo.service", "", true},
		{"drop-in", installed, "/run/systemd/system/demo.service.d/90-lattice-trial.conf", true},
		{"multiple", installed, "/etc/systemd/system/demo.service.d/10-local.conf /run/systemd/system/demo.service.d/90-lattice-trial.conf /usr/lib/systemd/system/service.d/99-last.conf", true},
		{"generator", "/run/systemd/generator/demo.service", "", false},
		{"unrelated", installed, "/run/systemd/system/demo.service.d/10-local.conf", false},
		{"other unit", installed, "/run/systemd/system/other.service.d/90-lattice-trial.conf", false},
		{"permanent", installed, "/etc/systemd/system/demo.service.d/90-lattice-trial.conf", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t)
			h.units.TrialStatusDir = filepath.Join(t.TempDir(), "missing")
			h.list = "demo.service loaded active running"
			h.show = shown("demo.service", "active", "running", tc.fragment, "DropInPaths="+tc.dropIns)
			want := map[string]any{"active": "active", "sub": "running"}
			if tc.trial {
				want["trial"] = true
			}
			if got := collectUnitState(t, h, scanTime); !reflect.DeepEqual(got, want) {
				t.Fatalf("state = %v, want %v", got, want)
			}
		})
	}
}

func TestUnitsCollectorTrialStatus(t *testing.T) {
	h := newHost(t)
	h.units.TrialStatusDir = t.TempDir()
	h.list = "demo.service loaded active running"
	h.show = shown("demo.service", "active", "running", "/usr/lib/systemd/system/demo.service")
	const active = `{"trial_id":"Ab_9-","state":"active","reason":"","at":"2026-12-24T00:00:00Z","extra":"` + secretMarker + `"}`
	atLimit := active + strings.Repeat(" ", 4096-len(active))
	for i, tc := range []struct {
		name, content, state, reason string
	}{
		{"at limit", atLimit, "active", ""},
		{"offline revert", `{"trial_id":"Ab_9-","state":"reverted","reason":"deadline_expired"}`, "reverted", "deadline_expired"},
		{"promoted", `{"trial_id":"Ab_9-","state":"promoted"}`, "promoted", ""},
		{"over limit", atLimit + " ", "", ""},
		{"malformed", active + "!", "", ""},
		{"missing id", `{"state":"active"}`, "", ""},
		{"unsafe id", `{"trial_id":"../file","state":"active"}`, "", ""},
		{"long id", strings.Replace(active, "Ab_9-", strings.Repeat("x", 65), 1), "", ""},
		{"unknown state", `{"trial_id":"x","state":"pending"}`, "", ""},
		{"null reason", `{"trial_id":"x","state":"reverted","reason":null}`, "", ""},
		{"unsafe reason", `{"trial_id":"x","state":"reverted","reason":"/private/path"}`, "", ""},
		{"long reason", `{"trial_id":"x","state":"reverted","reason":"` + strings.Repeat("a", 41) + `"}`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(h.units.TrialStatusDir, "demo.service.json"), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{"active": "active", "sub": "running"}
			if tc.state != "" {
				want["trial_id"], want["trial_state"] = "Ab_9-", tc.state
			}
			if tc.reason != "" {
				want["trial_reason"] = tc.reason
			}
			if got := collectUnitState(t, h, scanTime.Add(time.Duration(i)*time.Second)); !reflect.DeepEqual(got, want) {
				t.Fatalf("state = %v, want %v", got, want)
			}
		})
	}
	if h.calls["show"] != 1 {
		t.Fatal("expected status updates while systemctl show was cached")
	}
}

func TestUnitsCollectorRevertedDisabledUnit(t *testing.T) {
	h := newHost(t)
	h.units.TrialStatusDir = h.proc
	h.unitFiles = "demo.service disabled"
	h.show = shown("demo.service", "inactive", "dead", "/usr/lib/systemd/system/demo.service", "UnitFileState=disabled")
	h.write("demo.service.json", `{"trial_id":"abc","state":"reverted","reason":"check_failed"}`)
	if got := collectUnitState(t, h, scanTime); got["trial_state"] != "reverted" || got["active"] != "inactive" {
		t.Fatalf("lost status after revert: %v", got)
	}
}

func TestUnitsCollectorRevertedTransientUnitRemovedFromSystemd(t *testing.T) {
	h := newHost(t)
	h.units.TrialStatusDir = t.TempDir()
	h.list = "sshd.service loaded active running"
	h.show = shown("sshd.service", "active", "running", "/usr/lib/systemd/system/sshd.service")
	if err := os.WriteFile(filepath.Join(h.units.TrialStatusDir, "transient-app.service.json"), []byte(`{"trial_id":"tr_1","state":"reverted","reason":"deadline_expired"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	batch, err := h.units.Collect(t.Context(), "node-1", scanTime, NewCommandCache(h.run))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	for _, fact := range batch.Facts {
		if fact.Entity == "service:node-1/systemd/transient-app.service" && fact.Key == "service.state" {
			if err := json.Unmarshal(fact.Value, &got); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got["trial_id"] != "tr_1" || got["trial_state"] != "reverted" || got["trial_reason"] != "deadline_expired" || got["active"] != "inactive" {
		t.Fatalf("lost status after transient unit removal: %v", got)
	}
}

func TestUnitsCollectorTrialStatusStaysLocal(t *testing.T) {
	for _, unit := range []string{"../demo.service", "link.service", "nested/demo.service"} {
		t.Run(unit, func(t *testing.T) {
			h := newHost(t)
			h.units.TrialStatusDir = filepath.Join(h.proc, "status")
			const record = `{"trial_id":"foreign","state":"promoted"}`
			h.write("demo.service.json", record)
			h.write("status/nested/demo.service.json", record)
			if err := os.Symlink("../demo.service.json", filepath.Join(h.units.TrialStatusDir, "link.service.json")); err != nil {
				t.Fatal(err)
			}
			h.list = unit + " loaded active running"
			h.show = shown(unit, "active", "running", "")
			if got := collectUnitState(t, h, scanTime); got["trial_id"] != nil {
				t.Fatalf("read status outside the unit file: %v", got)
			}
		})
	}
}
