// Copied verbatim from Nebartva (github.com/carlos-sarmiento/nebartva), pkg/nebartvamint/mint.go.
// Only the package clause differs. Do not edit; copy again from Nebartva.

// Package nebartvamint mints the compact Ed25519 JWS tokens that Nebartva
// verifies for principal issuers, request signers and relays.
//
// It depends only on the Go standard library so a caller such as Ilekun can
// import or copy it. Nebartva's own tests verify tokens minted here with the
// real verifiers, so the byte format is the format Nebartva accepts.
//
// Every payload is the encoding/json encoding of the claim struct, with fields
// in declaration order. Nebartva re-encodes the decoded claims the same way
// and rejects any payload whose bytes differ, so callers must mint through
// these types rather than build JSON by hand. See README.md for each token.
package mint

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

const (
	LocalSessionVersion       = "nebartva.local-session.v1"
	ApprovalSessionVersion    = "nebartva.approval-session.v1"
	RequestAttestationVersion = "nebartva.request-attestation.v1"
	RelayedAttestationVersion = "nebartva.relayed-attestation.v1"

	LocalSessionType       = "nebartva-local-session+jws"
	ApprovalSessionType    = "nebartva-approval-session+jws"
	RequestAttestationType = "nebartva-request-attestation+jws"
	RelayedAttestationType = "nebartva-relayed-attestation+jws"

	// LocalSessionAudience is the aud of a local-session assertion, which is
	// only ever nested inside a request attestation.
	LocalSessionAudience = "nebartva-local-signer"
	// ApprovalSessionAudience is the aud of an approval proof sent to the
	// authority in the Agent-Approval-Assertion header.
	ApprovalSessionAudience = "nebartva-authority"
	// AuthorityServiceID is the aud of a request or relayed attestation sent
	// to the authority's own MCP endpoint in the Nebartva-Request header.
	AuthorityServiceID = "nebartva"

	// Header names under which the tokens travel.
	AgentSessionHeader    = "Agent-Session"
	ApprovalProofHeader   = "Agent-Approval-Assertion"
	RequestHeader         = "Nebartva-Request"
	MaximumCompactBytes   = 16 * 1024
	MaximumRelayedBytes   = 32 * 1024
	MaximumSessionLife    = 600
	MaximumAttestationAge = 60
)

// ErrInvalid reports claims Nebartva would reject. Errors never include claim
// values.
var ErrInvalid = errors.New("nebartvamint: invalid claims")

var (
	idPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	issuedIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}\.[a-z0-9-]{1,64}$`)
)

// Channel is an approval destination. OperatorChannel sends the approval to
// the Nebartva operator UI only.
type Channel struct {
	Adapter string `json:"adapter"`
	Target  string `json:"target"`
}

var OperatorChannel = Channel{Adapter: "operator", Target: "ui"}

// LocalSessionClaims is the nebartva.local-session.v1 payload. Version and
// Audience are filled in by LocalSession when empty. ApprovalChannel is the
// session's approval destination, read only by the authority's own MCP
// endpoint; omit it for a headless session.
type LocalSessionClaims struct {
	Version         string   `json:"version"`
	AgentID         string   `json:"agent_id"`
	SessionID       string   `json:"session_id"`
	RuntimeID       string   `json:"runtime_id"`
	IssuedAt        int64    `json:"iat"`
	ExpiresAt       int64    `json:"exp"`
	Audience        string   `json:"aud"`
	ApprovalChannel *Channel `json:"approval_channel,omitempty"`
}

// ApprovalSessionClaims is the nebartva.approval-session.v1 payload. Version
// and Audience are filled in by ApprovalSession when empty.
type ApprovalSessionClaims struct {
	Version         string   `json:"version"`
	AgentID         string   `json:"agent_id"`
	SessionID       string   `json:"session_id"`
	RuntimeID       string   `json:"runtime_id"`
	IssuedAt        int64    `json:"iat"`
	ExpiresAt       int64    `json:"exp"`
	Audience        string   `json:"aud"`
	ApprovalChannel *Channel `json:"approval_channel,omitempty"`
}

// AgentSessionClaims is the legacy V1 Agent-Session payload.
type AgentSessionClaims struct {
	AgentID   string `json:"agent_id"`
	SessionID string `json:"session_id"`
	IssuedAt  int64  `json:"iat"`
}

// RequestBinding binds one exact HTTP request. Headers holds only the
// lower-case content-type and idempotency-key headers that were sent, and
// IdempotencyKey must equal headers["idempotency-key"] when present.
type RequestBinding struct {
	Method         string            `json:"method"`
	PathQuery      string            `json:"path_query"`
	Headers        map[string]string `json:"headers"`
	BodySHA256     string            `json:"body_sha256"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
}

// RequestAttestationClaims is the nebartva.request-attestation.v1 payload.
// Assertion is a local-session assertion and ServiceID the audience service.
type RequestAttestationClaims struct {
	Version   string         `json:"version"`
	SignerID  string         `json:"signer_id"`
	Assertion string         `json:"assertion"`
	ServiceID string         `json:"aud"`
	Request   RequestBinding `json:"request"`
	JTI       string         `json:"jti"`
	IssuedAt  int64          `json:"iat"`
	ExpiresAt int64          `json:"exp"`
}

// RelayedAttestationClaims is the nebartva.relayed-attestation.v1 payload.
// Inbound is the request attestation the relay received for its own service
// and Request binds the rewritten request sent to ServiceID.
type RelayedAttestationClaims struct {
	Version   string         `json:"version"`
	RelayID   string         `json:"relay_id"`
	ServiceID string         `json:"aud"`
	Inbound   string         `json:"inbound"`
	Request   RequestBinding `json:"request"`
	JTI       string         `json:"jti"`
	IssuedAt  int64          `json:"iat"`
	ExpiresAt int64          `json:"exp"`
}

type protectedHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

// KeyID is the kid Nebartva derives for a public key: "sha256:" and the
// unpadded base64url SHA-256 of its DER SubjectPublicKeyInfo.
func KeyID(publicKey ed25519.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(der)
	return "sha256:" + base64.RawURLEncoding.EncodeToString(digest[:])
}

// BodySHA256 is the body digest a RequestBinding carries.
func BodySHA256(body []byte) string {
	digest := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// NewBinding builds a binding for a request. contentType and idempotencyKey
// are the exact header values sent, or empty when the header is absent.
func NewBinding(method, pathQuery, contentType, idempotencyKey string, body []byte) RequestBinding {
	headers := map[string]string{}
	if contentType != "" {
		headers["content-type"] = contentType
	}
	if idempotencyKey != "" {
		headers["idempotency-key"] = idempotencyKey
	}
	return RequestBinding{Method: method, PathQuery: pathQuery, Headers: headers, BodySHA256: BodySHA256(body), IdempotencyKey: idempotencyKey}
}

// NewJTI returns 32 random bytes as unpadded base64url (43 characters).
func NewJTI() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

// LocalSession mints a local-session assertion. For an issuer principal it is
// signed with an issuer key and RuntimeID must be the issuer's runtime_id.
func LocalSession(privateKey ed25519.PrivateKey, claims LocalSessionClaims) (string, error) {
	claims.Version = defaultString(claims.Version, LocalSessionVersion)
	claims.Audience = defaultString(claims.Audience, LocalSessionAudience)
	if claims.Version != LocalSessionVersion || claims.Audience != LocalSessionAudience || !sessionValid(claims.AgentID, claims.SessionID, claims.RuntimeID, claims.IssuedAt, claims.ExpiresAt) || !channelValid(claims.ApprovalChannel) {
		return "", ErrInvalid
	}
	return sign(privateKey, LocalSessionType, claims, MaximumCompactBytes)
}

// ApprovalSession mints an approval proof. ApprovalChannel is required by the
// grant endpoints; use OperatorChannel for the operator UI.
func ApprovalSession(privateKey ed25519.PrivateKey, claims ApprovalSessionClaims) (string, error) {
	claims.Version = defaultString(claims.Version, ApprovalSessionVersion)
	claims.Audience = defaultString(claims.Audience, ApprovalSessionAudience)
	if claims.Version != ApprovalSessionVersion || claims.Audience != ApprovalSessionAudience || !sessionValid(claims.AgentID, claims.SessionID, claims.RuntimeID, claims.IssuedAt, claims.ExpiresAt) || !channelValid(claims.ApprovalChannel) {
		return "", ErrInvalid
	}
	return sign(privateKey, ApprovalSessionType, claims, MaximumCompactBytes)
}

// AgentSession mints a legacy V1 Agent-Session token. Its header is exactly
// {"alg":"EdDSA"} with no kid, so Nebartva tries every key of the principal.
// It is accepted for one hour after IssuedAt.
func AgentSession(privateKey ed25519.PrivateKey, claims AgentSessionClaims) (string, error) {
	if !agentIDValid(claims.AgentID) || claims.SessionID == "" || len(claims.SessionID) > 512 || claims.IssuedAt <= 0 || len(privateKey) != ed25519.PrivateKeySize {
		return "", ErrInvalid
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", ErrInvalid
	}
	return compact(privateKey, []byte(`{"alg":"EdDSA"}`), payload, MaximumCompactBytes)
}

// RequestAttestation mints a request attestation signed by a request signer.
// Version is filled in when empty.
func RequestAttestation(privateKey ed25519.PrivateKey, claims RequestAttestationClaims) (string, error) {
	claims.Version = defaultString(claims.Version, RequestAttestationVersion)
	if claims.Version != RequestAttestationVersion || !idPattern.MatchString(claims.SignerID) || !idPattern.MatchString(claims.ServiceID) || claims.Assertion == "" || len(claims.Assertion) > MaximumCompactBytes || !attestationWindowValid(claims.JTI, claims.IssuedAt, claims.ExpiresAt) || !bindingValid(claims.Request) {
		return "", ErrInvalid
	}
	return sign(privateKey, RequestAttestationType, claims, MaximumCompactBytes)
}

// RelayedAttestation mints a relayed attestation signed by a relay. IssuedAt
// must fall within the inbound attestation's validity, from its iat (less
// the authority's clock skew) to before its exp. Version is filled in when
// empty.
func RelayedAttestation(privateKey ed25519.PrivateKey, claims RelayedAttestationClaims) (string, error) {
	claims.Version = defaultString(claims.Version, RelayedAttestationVersion)
	if claims.Version != RelayedAttestationVersion || !idPattern.MatchString(claims.RelayID) || !idPattern.MatchString(claims.ServiceID) || claims.Inbound == "" || len(claims.Inbound) > MaximumCompactBytes || !attestationWindowValid(claims.JTI, claims.IssuedAt, claims.ExpiresAt) || !bindingValid(claims.Request) {
		return "", ErrInvalid
	}
	return sign(privateKey, RelayedAttestationType, claims, MaximumRelayedBytes)
}

func sign(privateKey ed25519.PrivateKey, tokenType string, claims any, maximum int) (string, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return "", ErrInvalid
	}
	header, err := json.Marshal(protectedHeader{Algorithm: "EdDSA", KeyID: KeyID(privateKey.Public().(ed25519.PublicKey)), Type: tokenType})
	if err != nil {
		return "", ErrInvalid
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", ErrInvalid
	}
	return compact(privateKey, header, payload, maximum)
}

func compact(privateKey ed25519.PrivateKey, header, payload []byte, maximum int) (string, error) {
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	token := input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(input)))
	if len(token) > maximum {
		return "", ErrInvalid
	}
	return token, nil
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func agentIDValid(agentID string) bool {
	return idPattern.MatchString(agentID) || issuedIDPattern.MatchString(agentID)
}

func sessionValid(agentID, sessionID, runtimeID string, issuedAt, expiresAt int64) bool {
	return agentIDValid(agentID) && sessionID != "" && len(sessionID) <= 512 && idPattern.MatchString(runtimeID) && issuedAt > 0 && expiresAt > issuedAt && expiresAt-issuedAt <= MaximumSessionLife
}

func attestationWindowValid(jti string, issuedAt, expiresAt int64) bool {
	return len(jti) >= 22 && len(jti) <= 128 && issuedAt > 0 && expiresAt > issuedAt && expiresAt-issuedAt <= MaximumAttestationAge
}

func channelValid(channel *Channel) bool {
	if channel == nil {
		return true
	}
	switch channel.Adapter {
	case "ikat":
		return channel.Target != "" && len(channel.Target) <= 256 && !strings.ContainsAny(channel.Target, "\r\n")
	case OperatorChannel.Adapter:
		return channel.Target == OperatorChannel.Target
	}
	return false
}

// bindingValid mirrors the authority's structural checks so a bad binding
// fails when minted instead of at the upstream.
func bindingValid(binding RequestBinding) bool {
	if binding.Method == "" || len(binding.Method) > 16 || strings.Trim(binding.Method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return false
	}
	if binding.PathQuery == "" || len(binding.PathQuery) > 4096 || binding.PathQuery[0] != '/' || strings.ContainsAny(binding.PathQuery, "\r\n#") {
		return false
	}
	if len(binding.Headers) > 8 {
		return false
	}
	for name, value := range binding.Headers {
		if (name != "content-type" && name != "idempotency-key") || value == "" || len(value) > 512 || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n") {
			return false
		}
	}
	if binding.IdempotencyKey != "" && (len(binding.IdempotencyKey) > 256 || strings.TrimSpace(binding.IdempotencyKey) != binding.IdempotencyKey || strings.ContainsAny(binding.IdempotencyKey, "\r\n")) {
		return false
	}
	headerKey, hasHeaderKey := binding.Headers["idempotency-key"]
	if (binding.IdempotencyKey == "") == hasHeaderKey || headerKey != binding.IdempotencyKey {
		return false
	}
	digest, err := base64.RawURLEncoding.DecodeString(binding.BodySHA256)
	return err == nil && len(digest) == sha256.Size && base64.RawURLEncoding.EncodeToString(digest) == binding.BodySHA256
}
