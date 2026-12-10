// Package secrets manages Ilekun's generated key files and the
// AES-256-GCM sealing built on them.
//
// The data directory holds two files, created on first start when absent,
// mode 0600:
//
//   - credentials.key: 32 random bytes. Never used directly; HKDF-SHA256
//     derives one subkey per purpose (credential encryption, the MCP engine's
//     requestState key, the UI's CSRF key).
//   - signing.key: the 32-byte Ed25519 seed Ilekun uses as Nebartva issuer,
//     signer and relay.
//
// Existing key files are refused when they are symlinks, not regular files,
// readable or writable by group or others, or the wrong size.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// File names inside the data directory.
const (
	CredentialsKeyFile = "credentials.key"
	SigningKeyFile     = "signing.key"
)

const keySize = 32

// HKDF info strings. Changing one invalidates everything sealed under it.
const (
	infoCredentials  = "ilekun/credentials/v1"
	infoRequestState = "ilekun/mcp-request-state/v1"
	infoCSRF         = "ilekun/ui-csrf/v1"
)

// Keys holds the loaded key material.
type Keys struct {
	master  []byte
	signing ed25519.PrivateKey
}

// LoadOrCreate loads both key files from dataDir, generating any that are
// absent. dataDir is created with mode 0700 when missing.
func LoadOrCreate(dataDir string) (*Keys, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	master, err := loadOrCreateFile(filepath.Join(dataDir, CredentialsKeyFile))
	if err != nil {
		return nil, err
	}
	seed, err := loadOrCreateFile(filepath.Join(dataDir, SigningKeyFile))
	if err != nil {
		return nil, err
	}
	return &Keys{master: master, signing: ed25519.NewKeyFromSeed(seed)}, nil
}

func loadOrCreateFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return createKeyFile(path)
	case err != nil:
		return nil, fmt.Errorf("inspect %s: %w", path, err)
	}
	if err := checkKeyFile(path, info); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	// Re-check the opened file, so a swap between Lstat and open is caught.
	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", path, err)
	}
	if !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s changed while being opened", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, keySize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) != keySize {
		return nil, fmt.Errorf("%s must hold exactly %d bytes", path, keySize)
	}
	return data, nil
}

func checkKeyFile(path string, info fs.FileInfo) error {
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to use it", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o; it must not be accessible by group or others (use 0600)", path, perm)
	}
	if info.Size() != keySize {
		return fmt.Errorf("%s must hold exactly %d bytes", path, keySize)
	}
	return nil
}

func createKeyFile(path string) ([]byte, error) {
	data := make([]byte, keySize)
	if _, err := rand.Read(data); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	// Chmod as well as the create mode, which the umask may have narrowed.
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("write %s: %w", path, err)
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return data, nil
}

// SigningKey is Ilekun's Ed25519 private key.
func (k *Keys) SigningKey() ed25519.PrivateKey { return k.signing }

// SigningPublicKey is the public half of SigningKey.
func (k *Keys) SigningPublicKey() ed25519.PublicKey {
	return k.signing.Public().(ed25519.PublicKey)
}

// SigningPublicKeyBase64URL is the public key in unpadded base64url, the form
// Nebartva's configuration takes.
func (k *Keys) SigningPublicKeyBase64URL() string {
	return base64.RawURLEncoding.EncodeToString(k.SigningPublicKey())
}

// CredentialSealer seals upstream credentials.
func (k *Keys) CredentialSealer() *Sealer {
	s, err := NewSealer(k.derive(infoCredentials))
	if err != nil {
		panic(err) // derive always returns 32 bytes
	}
	return s
}

// StateKey is the 32-byte key for the engine's sealed requestState.
func (k *Keys) StateKey() []byte { return k.derive(infoRequestState) }

// CSRFKey is the 32-byte HMAC key for the UI's CSRF tokens.
func (k *Keys) CSRFKey() []byte { return k.derive(infoCSRF) }

func (k *Keys) derive(info string) []byte {
	key, err := hkdf.Key(sha256.New, k.master, nil, info, keySize)
	if err != nil {
		panic(err)
	}
	return key
}

// Sealer is AES-256-GCM with a random 96-bit nonce prefixed to each sealed
// value.
type Sealer struct {
	aead cipher.AEAD
}

// NewSealer builds a Sealer from a 32-byte key.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("sealer key must be %d bytes", keySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// ErrOpen means a sealed value failed authentication: wrong key, wrong
// associated data, or tampering.
var ErrOpen = errors.New("sealed value failed authentication")

// Seal encrypts plaintext bound to associatedData.
func (s *Sealer) Seal(plaintext, associatedData []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize(), s.aead.NonceSize()+len(plaintext)+s.aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plaintext, associatedData), nil
}

// Open decrypts a value produced by Seal with the same associatedData.
func (s *Sealer) Open(sealed, associatedData []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(sealed) < n+s.aead.Overhead() {
		return nil, ErrOpen
	}
	out, err := s.aead.Open(nil, sealed[:n], sealed[n:], associatedData)
	if err != nil {
		return nil, ErrOpen
	}
	return out, nil
}
