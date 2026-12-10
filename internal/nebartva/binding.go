package nebartva

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

var errBinding = errors.New("nebartva: request cannot be bound")

// requestBinding binds one exact HTTP request the way Nebartva's
// requestattestation.NewBinding does: only content-type and idempotency-key
// are bound, each must appear at most once, and the idempotency key is
// repeated as idempotency_key.
func requestBinding(method, pathQuery string, header http.Header, body []byte) (mint.RequestBinding, error) {
	values := map[string]string{}
	for _, name := range []string{"Content-Type", "Idempotency-Key"} {
		found := headerValues(header, name)
		if len(found) > 1 {
			return mint.RequestBinding{}, errBinding
		}
		if len(found) == 1 {
			values[name] = strings.TrimSpace(found[0])
			if values[name] == "" {
				return mint.RequestBinding{}, errBinding
			}
		}
	}
	binding := mint.NewBinding(method, pathQuery, values["Content-Type"], values["Idempotency-Key"], body)
	if !validBinding(binding) {
		return mint.RequestBinding{}, errBinding
	}
	return binding, nil
}

// headerValues returns every value of name, including ones stored under a
// non-canonical key, so a hand-built header map cannot hide a duplicate.
func headerValues(header http.Header, name string) []string {
	var values []string
	for key, list := range header {
		if strings.EqualFold(key, name) {
			values = append(values, list...)
		}
	}
	return values
}

// inboundPathQuery is the request target as the client sent it.
func inboundPathQuery(r *http.Request) string {
	if strings.HasPrefix(r.RequestURI, "/") {
		return r.RequestURI
	}
	return r.URL.RequestURI()
}

// validBinding mirrors Nebartva's ValidateBinding, so a request it would
// reject is refused before the attestation's jti is spent.
func validBinding(binding mint.RequestBinding) bool {
	if binding.Method == "" || len(binding.Method) > 16 || strings.Trim(binding.Method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return false
	}
	if binding.PathQuery == "" || len(binding.PathQuery) > 4096 || binding.PathQuery[0] != '/' || strings.ContainsAny(binding.PathQuery, "\r\n#") {
		return false
	}
	parsed, err := url.ParseRequestURI(binding.PathQuery)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.RequestURI() != binding.PathQuery {
		return false
	}
	for name, value := range binding.Headers {
		if (name != "content-type" && name != "idempotency-key") || value == "" || len(value) > 512 || strings.ContainsAny(value, "\r\n") {
			return false
		}
	}
	return len(binding.IdempotencyKey) <= 256
}

// attestationClaims are the parts of an inbound request attestation Ilekun
// reads. Nebartva verifies the token; Ilekun parses it only to check its
// shape before spending its jti, to learn the runtime (Nebartva's answer
// names only the agent), and to keep relayed attestations inside the
// inbound token's validity.
type attestationClaims struct {
	mint.RequestAttestationClaims
	Local mint.LocalSessionClaims
}

// parseInbound decodes an inbound request attestation without verifying it.
// Callers trust its fields only after Nebartva has accepted the token.
func parseInbound(token string) (attestationClaims, error) {
	if token == "" || len(token) > mint.MaximumCompactBytes || strings.TrimSpace(token) != token {
		return attestationClaims{}, errors.New("nebartva: attestation size or shape invalid")
	}
	var claims attestationClaims
	if err := parseCompact(token, mint.RequestAttestationType, &claims.RequestAttestationClaims); err != nil {
		return attestationClaims{}, err
	}
	if claims.Version != mint.RequestAttestationVersion {
		return attestationClaims{}, errors.New("nebartva: attestation version invalid")
	}
	if err := parseCompact(claims.Assertion, mint.LocalSessionType, &claims.Local); err != nil {
		return attestationClaims{}, err
	}
	if claims.Local.Version != mint.LocalSessionVersion || claims.Local.AgentID == "" || claims.Local.RuntimeID == "" {
		return attestationClaims{}, errors.New("nebartva: assertion claims invalid")
	}
	return claims, nil
}

// parseCompact decodes a compact JWS of the given typ into claims.
func parseCompact(token, tokenType string, claims any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("nebartva: token is not a compact JWS")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("nebartva: token header invalid")
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
		Type      string `json:"typ"`
	}
	if decodeStrict(headerBytes, 1024, &header) != nil || header.Algorithm != "EdDSA" || header.Type != tokenType {
		return errors.New("nebartva: token header invalid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || decodeStrict(payload, mint.MaximumCompactBytes, claims) != nil {
		return errors.New("nebartva: token payload invalid")
	}
	return nil
}

// marshalPayload re-encodes a capability payload.
func marshalPayload(value any) json.RawMessage {
	encoded, _ := json.Marshal(value)
	return encoded
}
