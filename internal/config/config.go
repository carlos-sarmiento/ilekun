// Package config loads Ilekun's YAML configuration.
//
// Decoding is strict: unknown fields, multiple documents and oversized files
// are rejected. Secret values use the Secret type, which never prints its
// value.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxConfigBytes = 1 << 20

// Defaults applied by Load when a field is absent.
const (
	DefaultBind          = "0.0.0.0:8690"
	DefaultServiceID     = "ilekun"
	DefaultAgentIDPrefix = "ilekun."
)

// Limits shared with the UI's handling of the auth gateway's identity headers
// .
const (
	MaxAllowedGroups      = 32
	MaxIdentityValueBytes = 2048
)

// Config is the whole configuration file.
type Config struct {
	Server   ServerConfig    `yaml:"server"`
	Nebartva *NebartvaConfig `yaml:"nebartva,omitempty"`
	Browser  BrowserConfig   `yaml:"browser"`
}

// ServerConfig is the listener and data location.
type ServerConfig struct {
	Bind         string `yaml:"bind"`
	PublicOrigin string `yaml:"public_origin"`
	DataDir      string `yaml:"data_dir"`
	// CacheDir holds HOME and package caches for stdio children (npm, uv).
	// Defaults to <data_dir>/cache.
	CacheDir string `yaml:"cache_dir,omitempty"`
}

// NebartvaConfig connects Ilekun to Nebartva. When the section is absent
// Ilekun runs without Nebartva and fails closed for everything that needs it.
type NebartvaConfig struct {
	AuthorityURL string `yaml:"authority_url"`
	ServiceID    string `yaml:"service_id"`
	// ServiceToken is optional; without it granted servers deny and relays
	// fail. It is set together with ValidationToken.
	ServiceToken Secret `yaml:"service_token,omitempty"`
	// ValidationToken authenticates Nebartva's calls to
	// /.well-known/nebartva/validate and /.well-known/nebartva/revocations.
	// Set together with ServiceToken.
	ValidationToken Secret `yaml:"validation_token,omitempty"`
	IssuerID        string `yaml:"issuer_id"`
	SignerID        string `yaml:"signer_id"`
	RelayID         string `yaml:"relay_id"`
	AgentIDPrefix   string `yaml:"agent_id_prefix"`
	// CAFile is an optional absolute path to a PEM bundle whose roots are
	// added to the pinned roots Ilekun trusts for the authority (for an
	// authority behind a private CA). It covers every call to the authority:
	// request verification, grant reads and the built-in nebartva tools.
	// The system roots are never used there.
	CAFile string `yaml:"ca_file,omitempty"`
}

// BrowserConfig is the operator UI's auth gateway trust boundary. The
// gateway signs humans in with OIDC and forwards X-Auth-* identity headers; the UI trusts them only from TrustedProxyIPs, for Host
// and Issuer, and admits only humans whose gateway groups include one of
// AllowedGroups. Ilekun has no operator users of its own.
type BrowserConfig struct {
	// Host is the exact Host header the UI answers to. It must be the
	// public origin's host (with its port, if any).
	Host string `yaml:"host"`
	// Issuer is compared exactly with X-Auth-Issuer.
	Issuer string `yaml:"issuer"`
	// TrustedProxyIPs are the socket peer addresses of the reverse proxy
	// that runs the gateway's ForwardAuth. Forwarded addresses never count.
	TrustedProxyIPs []string `yaml:"trusted_proxy_ips"`
	// AllowedGroups are the identity provider groups (X-Auth-Groups) whose members
	// may use the UI, matched exactly. Empty or missing admits nobody.
	AllowedGroups []string `yaml:"allowed_groups"`
}

// Secret is a configuration value that must never be printed or logged.
type Secret string

const redacted = "[REDACTED]"

// String implements fmt.Stringer without revealing the value.
func (Secret) String() string { return redacted }

// GoString implements fmt.GoStringer without revealing the value.
func (Secret) GoString() string { return redacted }

// LogValue implements slog.LogValuer without revealing the value.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText keeps JSON and YAML encodings redacted.
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// UnmarshalText reads the raw value. It is needed because MarshalText is
// defined.
func (s *Secret) UnmarshalText(b []byte) error { *s = Secret(b); return nil }

// Value returns the secret itself.
func (s Secret) Value() string { return string(s) }

// IsSet reports whether the secret has a value.
func (s Secret) IsSet() bool { return s != "" }

// Load reads, decodes, defaults and validates the file at path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read configuration: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read configuration: %w", err)
	}
	return Parse(data)
}

// Parse decodes, defaults and validates YAML configuration bytes.
func Parse(data []byte) (*Config, error) {
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("read configuration: file exceeds %d bytes", maxConfigBytes)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("decode configuration: file is empty")
		}
		return nil, fmt.Errorf("decode configuration: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode configuration: multiple YAML documents are not allowed")
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Server.Bind == "" {
		c.Server.Bind = DefaultBind
	}
	// One trailing "/" is accepted; anything else must already be the browser
	// spelling, which Validate checks.
	c.Server.PublicOrigin = strings.TrimSuffix(c.Server.PublicOrigin, "/")
	if c.Server.CacheDir == "" && c.Server.DataDir != "" {
		c.Server.CacheDir = filepath.Join(c.Server.DataDir, "cache")
	}
	c.Browser.Host = strings.ToLower(c.Browser.Host)
	if n := c.Nebartva; n != nil {
		n.AuthorityURL = strings.TrimRight(n.AuthorityURL, "/")
		if n.ServiceID == "" {
			n.ServiceID = DefaultServiceID
		}
		if n.IssuerID == "" {
			n.IssuerID = DefaultServiceID
		}
		if n.SignerID == "" {
			n.SignerID = DefaultServiceID
		}
		if n.RelayID == "" {
			n.RelayID = DefaultServiceID
		}
		if n.AgentIDPrefix == "" {
			n.AgentIDPrefix = DefaultAgentIDPrefix
		}
	}
}

var (
	nebartvaIDPattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	prefixPattern     = regexp.MustCompile(`^[a-z0-9_-]{1,32}\.$`)
	groupNamePattern  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
)

// ValidGroupName reports whether g is a well-formed auth gateway group name.
func ValidGroupName(g string) bool { return groupNamePattern.MatchString(g) }

// ValidIdentityValue reports whether v is a usable gateway identity value:
// nonempty, at most MaxIdentityValueBytes, printable ASCII, and without
// surrounding whitespace.
func ValidIdentityValue(v string) bool {
	if v == "" || len(v) > MaxIdentityValueBytes || strings.TrimSpace(v) != v {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// Validate reports every problem in the configuration at once.
func (c *Config) Validate() error {
	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }

	if _, _, err := net.SplitHostPort(c.Server.Bind); err != nil {
		add("server.bind %q is not host:port", c.Server.Bind)
	}
	if c.Server.PublicOrigin == "" {
		add("server.public_origin is required")
	} else if problem := originSpellingError(c.Server.PublicOrigin); problem != "" {
		// Spelling first, so a loopback written another way (127.1) is
		// answered with the value to use rather than a generic refusal.
		add("server.public_origin: %s", problem)
	} else if err := checkURL(c.Server.PublicOrigin, false); err != nil {
		add("server.public_origin: %v", err)
	}
	if c.Server.DataDir == "" {
		add("server.data_dir is required")
	} else if !filepath.IsAbs(c.Server.DataDir) {
		add("server.data_dir must be an absolute path")
	}
	if c.Server.CacheDir != "" && !filepath.IsAbs(c.Server.CacheDir) {
		add("server.cache_dir must be an absolute path")
	}

	c.validateBrowser(add)

	if n := c.Nebartva; n != nil {
		if n.AuthorityURL == "" {
			add("nebartva.authority_url is required when the nebartva section is present")
		} else if err := checkURL(n.AuthorityURL, true); err != nil {
			add("nebartva.authority_url: %v", err)
		}
		for field, value := range map[string]string{"service_id": n.ServiceID, "issuer_id": n.IssuerID, "signer_id": n.SignerID, "relay_id": n.RelayID} {
			if !nebartvaIDPattern.MatchString(value) {
				add("nebartva.%s %q is not a valid Nebartva ID", field, value)
			}
		}
		if !prefixPattern.MatchString(n.AgentIDPrefix) {
			add("nebartva.agent_id_prefix %q must be lowercase ID characters ending in '.'", n.AgentIDPrefix)
		}
		if n.ValidationToken.IsSet() != n.ServiceToken.IsSet() {
			add("nebartva.service_token and nebartva.validation_token must be set together")
		}
		if n.ServiceToken.IsSet() && n.ServiceToken == n.ValidationToken {
			add("nebartva.validation_token must differ from nebartva.service_token")
		}
		if n.CAFile != "" && !filepath.IsAbs(n.CAFile) {
			add("nebartva.ca_file %q must be an absolute path", n.CAFile)
		}
	}
	return errors.Join(problems...)
}

// validateBrowser checks the operator UI's gateway trust boundary.
func (c *Config) validateBrowser(add func(string, ...any)) {
	b := c.Browser
	switch {
	case b.Host == "":
		add("browser.host is required")
	default:
		// browser.host is public_origin's authority, compared in the
		// browser serialization so every origin startup accepts (IPv6, a
		// DNS trailing dot) has a matching browser.host. The value is not
		// quoted: like public_origin it may be a pasted secret.
		u, err := url.Parse(c.Server.PublicOrigin)
		if err != nil || u.Host == "" {
			break
		}
		want, wantOK := canonicalHost(strings.ToLower(u.Scheme), u.Host)
		got, gotOK := canonicalHost(strings.ToLower(u.Scheme), b.Host)
		switch {
		case !gotOK || strings.ContainsAny(b.Host, "/?#@"):
			add("browser.host must be a host with an optional port, as in server.public_origin")
		case wantOK && got != want:
			add("browser.host must be server.public_origin's host %q", want)
		}
	}
	if b.Issuer == "" {
		add("browser.issuer is required")
	} else if u, err := url.Parse(b.Issuer); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(b.Issuer, "?#") || !ValidIdentityValue(b.Issuer) {
		add("browser.issuer must be an HTTPS issuer URL without credentials, query or fragment")
	}
	if len(b.TrustedProxyIPs) == 0 {
		add("browser.trusted_proxy_ips is required")
	}
	for _, raw := range b.TrustedProxyIPs {
		// A socket peer never carries a zone, and unmapping a zoned
		// IPv4-mapped entry would silently drop it (::ffff:192.0.2.1%eth0
		// becomes 192.0.2.1), so a scoped entry is refused before parsing.
		if strings.Contains(raw, "%") {
			add("browser.trusted_proxy_ips: %q must not carry an IPv6 zone ID", raw)
		} else if _, err := netip.ParseAddr(raw); err != nil {
			add("browser.trusted_proxy_ips: %q is not an IP address", raw)
		}
	}
	unique := map[string]bool{}
	for _, g := range b.AllowedGroups {
		if !ValidGroupName(g) {
			add("browser.allowed_groups: %q must be 1-64 letters, digits, '.', '_', ':' or '-'", g)
		}
		unique[g] = true
	}
	if len(unique) > MaxAllowedGroups {
		add("browser.allowed_groups may list at most %d groups", MaxAllowedGroups)
	}
}

// checkURL requires an absolute http(s) URL without credentials, query or
// fragment. Plain http is allowed only for loopback hosts.
func checkURL(raw string, allowPath bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("not a URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return errors.New("must be scheme://host[:port] without credentials, query or fragment")
	}
	if !allowPath && u.Path != "" {
		return errors.New("must not have a path")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return errors.New("must use https unless the host is loopback")
		}
	default:
		return errors.New("must use https")
	}
	return nil
}

// IsLoopbackHost reports whether host is localhost or a loopback address.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// AgentIDPrefix is the principal ID prefix of token principals.
func (c *Config) AgentIDPrefix() string {
	if c.Nebartva != nil && c.Nebartva.AgentIDPrefix != "" {
		return c.Nebartva.AgentIDPrefix
	}
	return DefaultAgentIDPrefix
}

// NebartvaConfigured reports whether a Nebartva URL is configured.
func (c *Config) NebartvaConfigured() bool {
	return c.Nebartva != nil && c.Nebartva.AuthorityURL != ""
}

// Origin is the exact Origin header value browsers send for the UI.
func (c *Config) Origin() string {
	u, err := url.Parse(c.Server.PublicOrigin)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
