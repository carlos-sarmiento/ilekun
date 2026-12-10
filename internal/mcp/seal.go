package mcp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// requestState is what Ilekun seals into the requestState it hands a modern
// client for an input_required result.
type requestState struct {
	Alias     string `json:"a"`
	Principal string `json:"p"`
	Method    string `json:"m"`
	Name      string `json:"n"`
	// Upstream is the upstream's own requestState; HasUpstream says whether
	// it sent one.
	Upstream    string `json:"u,omitempty"`
	HasUpstream bool   `json:"hu,omitempty"`
	// Held names a held legacy upstream call.
	Held    string `json:"h,omitempty"`
	Expires int64  `json:"x"`
}

var errBadState = errors.New("requestState is invalid or expired")

const stateAAD = "ilekun requestState v1"

type sealer struct{ aead cipher.AEAD }

func newSealer(key []byte) (*sealer, error) {
	if len(key) == 0 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
	}
	if len(key) != 32 {
		return nil, errors.New("StateKey must be 32 bytes")
	}
	// Derive a dedicated key so StateKey can be shared with other uses.
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("ilekun mrtr requestState key"))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &sealer{aead: aead}, nil
}

func (s *sealer) seal(st requestState) string {
	plain, _ := json.Marshal(st)
	nonce := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(nonce)
	out := s.aead.Seal(nonce, nonce, plain, []byte(stateAAD))
	return base64.RawURLEncoding.EncodeToString(out)
}

func (s *sealer) open(v string) (requestState, error) {
	var st requestState
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) < s.aead.NonceSize() {
		return st, errBadState
	}
	plain, err := s.aead.Open(nil, b[:s.aead.NonceSize()], b[s.aead.NonceSize():], []byte(stateAAD))
	if err != nil {
		return st, errBadState
	}
	if err := json.Unmarshal(plain, &st); err != nil {
		return st, errBadState
	}
	if time.Now().Unix() > st.Expires {
		return st, errBadState
	}
	return st, nil
}

func randomID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
