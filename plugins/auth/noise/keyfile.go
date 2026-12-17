package noiseauth

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"ConnectWithMe/core/model"
	"github.com/tailscale/hujson"
)

const (
	keyFileType    = "cwm.node_key"
	keyFileVersion = 1
	keyPrefix      = "base64:"
)

var base32LowerNoPad = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// KeyFile represents the on-disk .cwmkey JSONC structure.
type KeyFile struct {
	Type       string `json:"type"`
	Version    int    `json:"version"`
	Name       string `json:"name,omitempty"`
	PrivateKey string `json:"private_key"`
}

// DeriveNodeID computes the canonical 26-character auth.noise NodeID from a 32-byte X25519 public key:
// "n_" + base32_lower_nopad(SHA-256(pub)[:15]).
func DeriveNodeID(pub [32]byte) model.NodeID {
	sum := sha256.Sum256(pub[:])
	return model.NodeID("n_" + base32LowerNoPad.EncodeToString(sum[:15]))
}

// EncodeKey formats a 32-byte key as "base64:<44 chars>".
func EncodeKey(k [32]byte) string {
	return keyPrefix + base64.StdEncoding.EncodeToString(k[:])
}

// DecodeKey parses a "base64:<44 chars>" 32-byte key.
func DecodeKey(s string) ([32]byte, error) {
	var out [32]byte
	if !strings.HasPrefix(s, keyPrefix) {
		return out, fmt.Errorf("auth.noise: key must start with %q", keyPrefix)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, keyPrefix))
	if err != nil {
		return out, fmt.Errorf("auth.noise: invalid base64 key: %w", err)
	}
	if len(raw) != 32 {
		return out, fmt.Errorf("auth.noise: expected 32-byte key, got %d bytes", len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

// DerivePublicKey derives the 32-byte X25519 public key from a 32-byte private key.
func DerivePublicKey(priv [32]byte) ([32]byte, error) {
	var pub [32]byte
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return pub, fmt.Errorf("auth.noise: invalid X25519 private key: %w", err)
	}
	copy(pub[:], k.PublicKey().Bytes())
	return pub, nil
}

// GenerateKeypair creates a fresh random X25519 keypair.
func GenerateKeypair() (priv [32]byte, pub [32]byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return priv, pub, err
	}
	copy(priv[:], k.Bytes())
	copy(pub[:], k.PublicKey().Bytes())
	return priv, pub, nil
}

// LoadKeyFile reads and parses a .cwmkey JSONC file, returning private key, public key, name, and file mode.
func LoadKeyFile(path string) (priv [32]byte, pub [32]byte, name string, mode os.FileMode, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return priv, pub, "", 0, fmt.Errorf("auth.noise: stat key file %q: %w", path, err)
	}
	mode = info.Mode().Perm()

	raw, err := os.ReadFile(path)
	if err != nil {
		return priv, pub, "", mode, fmt.Errorf("auth.noise: read key file %q: %w", path, err)
	}
	std, err := hujson.Standardize(raw)
	if err != nil {
		return priv, pub, "", mode, fmt.Errorf("auth.noise: parse key file %q: %w", path, err)
	}
	var kf KeyFile
	if err := json.Unmarshal(std, &kf); err != nil {
		return priv, pub, "", mode, fmt.Errorf("auth.noise: decode key file %q: %w", path, err)
	}
	if kf.Type != keyFileType {
		return priv, pub, "", mode, fmt.Errorf("auth.noise: unsupported key file type %q", kf.Type)
	}
	if kf.Version != keyFileVersion {
		return priv, pub, "", mode, fmt.Errorf("auth.noise: unsupported key file version %d", kf.Version)
	}
	priv, err = DecodeKey(kf.PrivateKey)
	if err != nil {
		return priv, pub, "", mode, fmt.Errorf("auth.noise: invalid private_key in %q: %w", path, err)
	}
	pub, err = DerivePublicKey(priv)
	if err != nil {
		return priv, pub, "", mode, fmt.Errorf("auth.noise: derive public key in %q: %w", path, err)
	}
	return priv, pub, kf.Name, mode, nil
}

// WriteKeyFile writes a .cwmkey file with 0600 permissions.
func WriteKeyFile(path string, name string, priv [32]byte) error {
	if path == "" {
		return errors.New("auth.noise: empty key file path")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("auth.noise: mkdir %q: %w", dir, err)
		}
	}
	kf := KeyFile{
		Type:       keyFileType,
		Version:    keyFileVersion,
		Name:       name,
		PrivateKey: EncodeKey(priv),
	}
	data, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}
