// Package sealkey keeps the node's X25519 seal key, the recipient a
// model.SecretEnvelope is sealed to, so a secret reaches a task without its
// plaintext ever passing through the control plane's state, a plan or a task
// script. The private key is generated on the node, stays in <stateDir>/seal.key
// (0600) and never leaves it; only the age recipient string is reported.
package sealkey

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/LatticeNet/lattice-node-agent/internal/statefile"
	"github.com/LatticeNet/lattice-sdk/model"
)

const (
	// FileName is the seal key file inside the agent's state directory.
	FileName = "seal.key"
	// Algorithm is the only SecretEnvelope algorithm this binary opens.
	Algorithm = "age-x25519-v1"
	// MaxPlaintextBytes bounds one unsealed secret.
	MaxPlaintextBytes = 1 << 20

	maxKeyFileBytes = 4 << 10
)

// Key is the node's loaded seal identity.
type Key struct {
	identity *age.X25519Identity
}

// PublicKey is the age recipient string (age1...) the server seals to.
func (k *Key) PublicKey() string { return k.identity.Recipient().String() }

// LoadOrCreate loads <stateDir>/seal.key, generating it first when it does
// not exist. A key file that group or others can read is refused rather
// than used: a leaked seal key opens every envelope sealed to this node.
func LoadOrCreate(stateDir string) (*Key, bool, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, false, errors.New("seal key needs a state directory")
	}
	path := filepath.Join(stateDir, FileName)
	key, err := Load(path)
	if err == nil {
		return key, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, false, fmt.Errorf("generate seal key: %w", err)
	}
	doc := fmt.Sprintf("# lattice-agent seal key, created %s\n# public key: %s\n%s\n",
		time.Now().UTC().Format(time.RFC3339), identity.Recipient().String(), identity.String())
	if err := statefile.WriteAtomic(path, []byte(doc), 0o600); err != nil {
		return nil, false, fmt.Errorf("write seal key: %w", err)
	}
	return &Key{identity: identity}, true, nil
}

// Load reads an existing seal key file from a single opened descriptor to
// prevent stat-to-open TOCTOU swaps.
func Load(path string) (*Key, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- path is <stateDir>/seal.key
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("seal key %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("seal key %s mode is %04o; group and others must have no access", path, perm)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("seal key %s is owned by uid %d, want %d", path, st.Uid, os.Geteuid())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxKeyFileBytes {
		return nil, fmt.Errorf("seal key %s exceeds %d bytes", path, maxKeyFileBytes)
	}
	identities, err := age.ParseIdentities(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("parse seal key %s: %w", path, err)
	}
	if len(identities) != 1 {
		return nil, fmt.Errorf("seal key %s must hold exactly one identity", path)
	}
	identity, ok := identities[0].(*age.X25519Identity)
	if !ok {
		return nil, fmt.Errorf("seal key %s is not an X25519 identity", path)
	}
	return &Key{identity: identity}, nil
}

// UnsealEnvelope opens an envelope claimed for one task on this node. It
// refuses an envelope for another node, another task, another recipient, an
// unknown algorithm or one past its expiry before it decrypts anything, and
// bounds the plaintext to MaxPlaintextBytes. Ciphertext may be binary or
// ASCII-armored age.
func (k *Key) UnsealEnvelope(env model.SecretEnvelope, nodeID, taskID string, now time.Time) ([]byte, error) {
	switch {
	case env.Algorithm != Algorithm:
		return nil, fmt.Errorf("secret %s: algorithm %q is not %s", env.SecretID, env.Algorithm, Algorithm)
	case env.NodeID != nodeID:
		return nil, fmt.Errorf("secret %s is sealed for node %q, not %q", env.SecretID, env.NodeID, nodeID)
	case env.TaskID != taskID:
		return nil, fmt.Errorf("secret %s is claimed for task %q, not %q", env.SecretID, env.TaskID, taskID)
	case env.RecipientPubKey != k.PublicKey():
		return nil, fmt.Errorf("secret %s is sealed to another seal key", env.SecretID)
	case !env.ExpiresAt.IsZero() && !now.Before(env.ExpiresAt):
		return nil, fmt.Errorf("secret %s envelope expired at %s", env.SecretID, env.ExpiresAt.UTC().Format(time.RFC3339))
	case len(env.Ciphertext) == 0:
		return nil, fmt.Errorf("secret %s envelope is empty", env.SecretID)
	}
	var src io.Reader = bytes.NewReader(env.Ciphertext)
	if bytes.HasPrefix(bytes.TrimSpace(env.Ciphertext), []byte(armor.Header)) {
		src = armor.NewReader(bufio.NewReader(src))
	}
	r, err := age.Decrypt(src, k.identity)
	if err != nil {
		return nil, fmt.Errorf("secret %s: unseal: %w", env.SecretID, err)
	}
	plain, err := io.ReadAll(io.LimitReader(r, MaxPlaintextBytes+1))
	if err != nil {
		return nil, fmt.Errorf("secret %s: unseal: %w", env.SecretID, err)
	}
	if len(plain) > MaxPlaintextBytes {
		return nil, fmt.Errorf("secret %s is over the %d byte bound", env.SecretID, MaxPlaintextBytes)
	}
	return plain, nil
}
