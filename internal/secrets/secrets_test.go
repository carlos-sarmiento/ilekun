package secrets

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreateGeneratesAndReloads(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	k1, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{CredentialsKeyFile, SigningKeyFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 || info.Size() != 32 {
			t.Fatalf("%s: mode %v size %d", name, info.Mode(), info.Size())
		}
	}
	k2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !k1.SigningPublicKey().Equal(k2.SigningPublicKey()) {
		t.Fatal("signing key changed across loads")
	}
	if !bytes.Equal(k1.StateKey(), k2.StateKey()) {
		t.Fatal("state key changed across loads")
	}
	pub, err := base64.RawURLEncoding.DecodeString(k1.SigningPublicKeyBase64URL())
	if err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key encoding: %v", err)
	}
	msg := []byte("hello")
	if !ed25519.Verify(pub, msg, ed25519.Sign(k1.SigningKey(), msg)) {
		t.Fatal("signature does not verify")
	}
}

func TestDerivedKeysAreDistinct(t *testing.T) {
	k, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{k.master, k.StateKey(), k.CSRFKey(), k.derive(infoCredentials)}
	for i := range keys {
		if len(keys[i]) != 32 {
			t.Fatalf("key %d has %d bytes", i, len(keys[i]))
		}
		for j := i + 1; j < len(keys); j++ {
			if bytes.Equal(keys[i], keys[j]) {
				t.Fatalf("keys %d and %d are equal", i, j)
			}
		}
	}
}

func TestRefusesBadKeyFiles(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"group readable": func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, CredentialsKeyFile), make([]byte, 32), 0o640)
		},
		"world readable signing": func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, SigningKeyFile), make([]byte, 32), 0o604)
		},
		"wrong size": func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, CredentialsKeyFile), make([]byte, 31), 0o600)
		},
		"symlink": func(t *testing.T, dir string) {
			target := filepath.Join(t.TempDir(), "real.key")
			writeFile(t, target, make([]byte, 32), 0o600)
			if err := os.Symlink(target, filepath.Join(dir, CredentialsKeyFile)); err != nil {
				t.Fatal(err)
			}
		},
		"dangling symlink": func(t *testing.T, dir string) {
			if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, SigningKeyFile)); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, CredentialsKeyFile), 0o700); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			setup(t, dir)
			if _, err := LoadOrCreate(dir); err == nil {
				t.Fatal("bad key file accepted")
			}
		})
	}
}

func writeFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestSealOpen(t *testing.T) {
	k, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := k.CredentialSealer()
	plaintext := []byte("super secret value")
	ad := []byte("server-1\x00token")
	sealed, err := s.Seal(plaintext, ad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plaintext) {
		t.Fatal("ciphertext contains plaintext")
	}
	again, _ := s.Seal(plaintext, ad)
	if bytes.Equal(sealed, again) {
		t.Fatal("nonce reuse: two seals are identical")
	}
	got, err := s.Open(sealed, ad)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("open: %v %q", err, got)
	}
	if _, err := s.Open(sealed, []byte("server-2\x00token")); err != ErrOpen {
		t.Fatalf("wrong associated data: %v", err)
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	if _, err := s.Open(tampered, ad); err != ErrOpen {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := s.Open(sealed[:5], ad); err != ErrOpen {
		t.Fatalf("short: %v", err)
	}
	other, _ := NewSealer(k.StateKey())
	if _, err := other.Open(sealed, ad); err != ErrOpen {
		t.Fatalf("other key: %v", err)
	}
	if _, err := NewSealer(make([]byte, 16)); err == nil {
		t.Fatal("short key accepted")
	}
}
