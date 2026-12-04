package sealkey

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/LatticeNet/lattice-sdk/model"
)

func seal(t *testing.T, recipient string, plain []byte, armored bool) []byte {
	t.Helper()
	r, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	var sink interface {
		Write([]byte) (int, error)
		Close() error
	}
	var armorWriter interface{ Close() error }
	if armored {
		aw := armor.NewWriter(&buf)
		armorWriter = aw
		sink, err = age.Encrypt(aw, r)
	} else {
		sink, err = age.Encrypt(&buf, r)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if armorWriter != nil {
		if err := armorWriter.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestLoadOrCreateGeneratesOnceAndReloads(t *testing.T) {
	dir := t.TempDir()
	first, created, err := LoadOrCreate(dir)
	if err != nil || !created {
		t.Fatalf("first LoadOrCreate = created %v err %v", created, err)
	}
	if !strings.HasPrefix(first.PublicKey(), "age1") {
		t.Fatalf("public key %q is not an age recipient", first.PublicKey())
	}
	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("seal key mode %04o, want 0600", perm)
	}
	second, created, err := LoadOrCreate(dir)
	if err != nil || created {
		t.Fatalf("second LoadOrCreate = created %v err %v", created, err)
	}
	if second.PublicKey() != first.PublicKey() {
		t.Fatal("reload produced a different key")
	}
}

func TestLoadRefusesReadableKeyFile(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileName)
	if err := os.Chmod(path, 0o644); err != nil { // #nosec G302 -- the test loosens the mode to see it refused
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("a group-readable seal key was accepted")
	}
}

func TestUnsealEnvelope(t *testing.T) {
	key, _, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	base := model.SecretEnvelope{
		SecretID: "sec_aaaaaaaaaaaaaaaa", NodeID: "node_bbbbbbbbbbbbbbbb", TaskID: "task-1",
		Algorithm: Algorithm, RecipientPubKey: key.PublicKey(), ExpiresAt: now.Add(time.Minute),
	}
	for _, armored := range []bool{false, true} {
		env := base
		env.Ciphertext = seal(t, key.PublicKey(), []byte("s3cret"), armored)
		got, err := key.UnsealEnvelope(env, base.NodeID, base.TaskID, now)
		if err != nil || string(got) != "s3cret" {
			t.Fatalf("armored=%v unseal = %q, %v", armored, got, err)
		}
	}

	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	good := base
	good.Ciphertext = seal(t, key.PublicKey(), []byte("s3cret"), false)
	for name, mutate := range map[string]func(*model.SecretEnvelope){
		"wrong node":      func(e *model.SecretEnvelope) { e.NodeID = "node_cccccccccccccccc" },
		"wrong task":      func(e *model.SecretEnvelope) { e.TaskID = "task-2" },
		"wrong algorithm": func(e *model.SecretEnvelope) { e.Algorithm = "plain" },
		"expired":         func(e *model.SecretEnvelope) { e.ExpiresAt = now },
		"other recipient": func(e *model.SecretEnvelope) { e.RecipientPubKey = other.Recipient().String() },
		"sealed to other": func(e *model.SecretEnvelope) {
			e.Ciphertext = seal(t, other.Recipient().String(), []byte("x"), false)
		},
		"empty": func(e *model.SecretEnvelope) { e.Ciphertext = nil },
	} {
		env := good
		mutate(&env)
		if _, err := key.UnsealEnvelope(env, base.NodeID, base.TaskID, now); err == nil {
			t.Errorf("%s: envelope was opened", name)
		}
	}
}

func TestUnsealEnvelopeBoundsPlaintext(t *testing.T) {
	key, _, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := model.SecretEnvelope{
		SecretID: "sec_aaaaaaaaaaaaaaaa", NodeID: "n", TaskID: "t", Algorithm: Algorithm,
		RecipientPubKey: key.PublicKey(),
		Ciphertext:      seal(t, key.PublicKey(), bytes.Repeat([]byte("x"), MaxPlaintextBytes+1), false),
	}
	if _, err := key.UnsealEnvelope(env, "n", "t", time.Now()); err == nil {
		t.Fatal("an oversized secret was returned")
	}
}
