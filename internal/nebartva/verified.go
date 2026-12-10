package nebartva

import (
	"crypto/sha256"
	"sync"
	"time"
)

// verifiedSet remembers inbound attestations Nebartva accepted, by SHA-256,
// until they expire. Attestations live at most 60 seconds, so the set holds
// about a minute of agent requests.
type verifiedSet struct {
	mu      sync.Mutex
	entries map[[32]byte]int64 // digest -> exp (Unix seconds)
}

func (s *verifiedSet) add(attestation string, expiresAt int64, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for digest, exp := range s.entries {
		if now.Unix() >= exp {
			delete(s.entries, digest)
		}
	}
	if now.Unix() < expiresAt {
		s.entries[sha256.Sum256([]byte(attestation))] = expiresAt
	}
}

func (s *verifiedSet) has(attestation string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.entries[sha256.Sum256([]byte(attestation))]
	return ok && now.Unix() < exp
}
