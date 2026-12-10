// Package nebartva connects Ilekun to the Nebartva grant authority.
//
// It authenticates inbound agent and token requests,
// asks Nebartva for grant decisions on Ilekun's own capabilities (6.2),
// mints attestations for Nebartva-aware upstreams (6.3), supplies the
// headers the built-in "nebartva" server needs (7.2), and answers Nebartva's
// validation callback (6.2). Every failure denies.
//
// Tokens are minted only through internal/nebartva/mint, a verbatim copy of
// Nebartva's pkg/nebartvamint, because Nebartva rejects claim payloads whose
// bytes differ from Go's encoding of its claim structs.
package nebartva

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

const (
	// Lifetimes of what Ilekun mints. Nebartva allows up to 600 seconds for
	// assertions and 60 for attestations.
	assertionLifetime   = 300
	attestationLifetime = 30

	// timeout bounds each call to Nebartva's service API.
	timeout = "10s"
)

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	prefixPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}\.$`)
	suffixPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
)

// Config is Ilekun's Nebartva configuration. Empty IDs default
// to "ilekun", AgentIDPrefix to "ilekun." and RuntimeID to "ilekun". Without
// URL or the tokens every operation fails with core.ErrNebartvaUnavailable.
// URL, ServiceID and the two tokens form the `nebartva` configuration block of the shared
// resource package, which validates them (an https URL, 32 to 4096 visible
// ASCII characters per token).
type Config struct {
	// URL is Nebartva's base URL. The service API is under URL/v1/ and the
	// authority MCP is URL/mcp.
	URL          string
	ServiceID    string
	ServiceToken string
	// ValidationToken authenticates Nebartva's calls to the validation and
	// revocation callbacks. Without it both answer 503.
	ValidationToken string
	IssuerID        string
	SignerID        string
	RelayID         string
	AgentIDPrefix   string
	RuntimeID       string
	// CAFile is an optional PEM bundle added to the pinned authority roots;
	// nebartvaresource reads and checks it once.
	CAFile string
	// Transport replaces the HTTP transport used for Nebartva's service API
	// (tests). Redirects are never followed and calls time out after 10s.
	Transport http.RoundTripper
}

// Client talks to Nebartva with Ilekun's service credential and mints
// tokens with Ilekun's signing key, which is registered as principal issuer,
// request signer and relay.
type Client struct {
	cfg Config
	key ed25519.PrivateKey
	// resource verifies requests and reads grant status through the shared
	// Nebartva resource package; nil without a URL and service token.
	resource *nebartvaresource.Authorizer
	// resourceConfig is the `nebartva` configuration block resource was built from.
	resourceConfig *nebartvaresource.Config
	now            func() time.Time
	// verified holds the inbound attestations Nebartva accepted for Ilekun,
	// the only ones AttestUpstream relays.
	verified verifiedSet
}

// New validates cfg and returns a Client. key is Ilekun's Ed25519 signing
// key.
func New(cfg Config, key ed25519.PrivateKey) (*Client, error) {
	for _, field := range []*string{&cfg.ServiceID, &cfg.IssuerID, &cfg.SignerID, &cfg.RelayID, &cfg.RuntimeID} {
		if *field == "" {
			*field = "ilekun"
		}
	}
	if cfg.AgentIDPrefix == "" {
		cfg.AgentIDPrefix = "ilekun."
	}
	for name, value := range map[string]string{"service_id": cfg.ServiceID, "issuer_id": cfg.IssuerID, "signer_id": cfg.SignerID, "relay_id": cfg.RelayID, "runtime_id": cfg.RuntimeID} {
		if !idPattern.MatchString(value) {
			return nil, fmt.Errorf("nebartva: invalid %s", name)
		}
	}
	if !prefixPattern.MatchString(cfg.AgentIDPrefix) {
		return nil, errors.New("nebartva: agent_id_prefix must be an identifier followed by one dot")
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("nebartva: signing key must be an Ed25519 private key")
	}
	client := &Client{cfg: cfg, key: key, now: time.Now, verified: verifiedSet{entries: map[[32]byte]int64{}}}
	if cfg.URL != "" {
		parsed, err := url.Parse(cfg.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, errors.New("nebartva: url must be an https URL without credentials, query or fragment")
		}
		cfg.URL = strings.TrimRight(cfg.URL, "/")
		client.cfg.URL = cfg.URL
	}
	if (cfg.ValidationToken == "") != (cfg.ServiceToken == "") {
		return nil, errors.New("nebartva: service_token and validation_token are set together")
	}
	if cfg.URL != "" && cfg.ServiceToken != "" {
		raw := map[string]any{
			"authority_url":    cfg.URL,
			"service_id":       cfg.ServiceID,
			"service_token":    cfg.ServiceToken,
			"validation_token": cfg.ValidationToken,
			"timeout":          timeout,
		}
		if cfg.CAFile != "" {
			raw["ca_file"] = cfg.CAFile
		}
		resourceConfig, err := nebartvaresource.LoadConfig(raw)
		if err != nil {
			return nil, fmt.Errorf("nebartva: %w", err)
		}
		var options []nebartvaresource.AuthorizerOption
		if cfg.Transport != nil {
			options = append(options, nebartvaresource.WithTransport(cfg.Transport))
		}
		client.resourceConfig = resourceConfig
		client.resource = nebartvaresource.NewAuthorizer(resourceConfig, append(options, nebartvaresource.WithClock(func() time.Time { return client.now() }))...)
	}
	return client, nil
}

// authorityProxyTimeout bounds one built-in nebartva tool call:
// request_grant waits on the service's validation callback.
const authorityProxyTimeout = 60 * time.Second

// AuthorityHTTPClient is the HTTP client for the built-in nebartva tools'
// calls to the authority's MCP endpoint. It trusts what the resource client
// trusts, the pinned roots plus ca_file and never the platform store, so one
// nebartva.ca_file setting covers every call to the authority. It does not
// follow redirects. Nil when Nebartva is not configured.
func (c *Client) AuthorityHTTPClient() *http.Client {
	if c.resourceConfig == nil {
		return nil
	}
	transport := c.cfg.Transport
	if transport == nil {
		transport = authorityTransport(c.resourceConfig.CAPEM)
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       authorityProxyTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// authorityTransport mirrors nebartvaresource's own authority transport:
// exactly the pinned roots plus caPEM, which LoadConfig already checked.
func authorityTransport(caPEM []byte) http.RoundTripper {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(nebartvaresource.TrustRootsPEM())) {
		panic("nebartva: the pinned trust roots do not parse")
	}
	if len(caPEM) > 0 {
		pool.AppendCertsFromPEM(caPEM)
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	transport := base.Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	return transport
}

// Configured reports whether Nebartva can be called: a URL and a service
// token are set.
func (c *Client) Configured() bool {
	return c != nil && c.resource != nil
}

// ServiceID is Ilekun's own Nebartva service ID.
func (c *Client) ServiceID() string { return c.cfg.ServiceID }

// PublicKey is the public half of Ilekun's signing key.
func (c *Client) PublicKey() ed25519.PublicKey { return c.key.Public().(ed25519.PublicKey) }

// GatewayPrincipal is Ilekun's discovery identity:
// the agent ID prefix and core.GatewayName, with a fixed session, signed
// for by Ilekun's issuer and signer keys like a token principal.
func (c *Client) GatewayPrincipal() core.Principal {
	return core.Principal{Kind: core.PrincipalGateway, ID: c.cfg.AgentIDPrefix + core.GatewayName, RuntimeID: c.cfg.RuntimeID, TokenID: core.GatewaySessionID}
}

// IsTokenPrincipalID reports whether id is shaped like an ID Ilekun issues:
// the configured prefix and a suffix of 1 to 64 characters of [a-z0-9-].
func (c *Client) IsTokenPrincipalID(id string) bool {
	suffix, ok := strings.CutPrefix(id, c.cfg.AgentIDPrefix)
	return ok && suffixPattern.MatchString(suffix)
}

// decodeStrict decodes exactly one JSON value with no unknown fields.
func decodeStrict(data []byte, maximum int, destination any) error {
	if len(data) == 0 || len(data) > maximum {
		return errors.New("size out of bounds")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}
