package config

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const validYAML = `
server:
  bind: 0.0.0.0:8690
  public_origin: https://ilekun.example.test/
  data_dir: /var/lib/ilekun
nebartva:
  authority_url: https://nebartva.example.test
  service_token: svc-secret-value
  validation_token: callback-secret-value
browser:
  host: Ilekun.Example.Test
  issuer: https://id.example.test
  trusted_proxy_ips: [192.0.2.2]
  allowed_groups: [admins]
`

func TestParseValidAppliesDefaults(t *testing.T) {
	cfg, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.PublicOrigin != "https://ilekun.example.test" {
		t.Fatalf("public origin not trimmed: %q", cfg.Server.PublicOrigin)
	}
	if cfg.Server.CacheDir != "/var/lib/ilekun/cache" {
		t.Fatalf("cache dir default: %q", cfg.Server.CacheDir)
	}
	if cfg.Browser.Host != "ilekun.example.test" {
		t.Fatalf("browser host not normalized: %q", cfg.Browser.Host)
	}
	n := cfg.Nebartva
	if n.ServiceID != "ilekun" || n.IssuerID != "ilekun" || n.SignerID != "ilekun" || n.RelayID != "ilekun" || n.AgentIDPrefix != "ilekun." {
		t.Fatalf("nebartva defaults: %+v", n)
	}
	if !cfg.NebartvaConfigured() || cfg.AgentIDPrefix() != "ilekun." {
		t.Fatal("nebartva should be configured")
	}
	if cfg.Origin() != "https://ilekun.example.test" {
		t.Fatalf("origin: %q", cfg.Origin())
	}
	if n.ServiceToken.Value() != "svc-secret-value" {
		t.Fatal("service token not decoded")
	}
}

func TestParseWithoutNebartva(t *testing.T) {
	cfg, err := Parse([]byte(`
server:
  public_origin: http://127.0.0.1:8690
  data_dir: /tmp/ilekun
browser:
  host: 127.0.0.1:8690
  issuer: https://id.example
  trusted_proxy_ips: ["::1"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NebartvaConfigured() || cfg.Server.Bind != DefaultBind || cfg.AgentIDPrefix() != "ilekun." {
		t.Fatalf("unexpected: %+v", cfg)
	}
}

func TestParseRejects(t *testing.T) {
	base := map[string]string{
		"server": "server:\n  public_origin: https://ilekun.example\n  data_dir: /data\n",
		"op":     "browser:\n  host: ilekun.example\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n  allowed_groups: [admins]\n",
	}
	browser := func(fields string) string { return base["server"] + "browser:\n" + fields }
	cases := map[string]string{
		"unknown field":      base["server"] + base["op"] + "bogus: 1\n",
		"unknown nested":     "server:\n  public_origin: https://ilekun.example\n  data_dir: /data\n  extra: x\n" + base["op"],
		"two documents":      base["server"] + base["op"] + "---\nserver: {}\n",
		"empty":              "",
		"retired key":        "server:\n  external_url: https://ilekun.example\n  data_dir: /data\n" + base["op"],
		"http origin":        "server:\n  public_origin: http://ilekun.example\n  data_dir: /data\n" + base["op"],
		"origin path":        "server:\n  public_origin: https://ilekun.example/ui\n  data_dir: /data\n" + base["op"],
		"origin userinfo":    "server:\n  public_origin: https://u:p@ilekun.example\n  data_dir: /data\n" + base["op"],
		"relative data":      "server:\n  public_origin: https://ilekun.example\n  data_dir: data\n" + base["op"],
		"missing data":       "server:\n  public_origin: https://ilekun.example\n" + base["op"],
		"bad bind":           "server:\n  bind: nope\n  public_origin: https://ilekun.example\n  data_dir: /data\n" + base["op"],
		"no proxies":         browser("  host: ilekun.example\n  issuer: https://id.example\n"),
		"cidr proxy":         browser("  host: ilekun.example\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.0/8]\n"),
		"named proxy":        browser("  host: ilekun.example\n  issuer: https://id.example\n  trusted_proxy_ips: [proxy]\n"),
		"no host":            browser("  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n"),
		"host url":           browser("  host: https://ilekun.example\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n"),
		"host mismatch":      browser("  host: other.example\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n"),
		"host port mismatch": browser("  host: ilekun.example:8443\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n"),
		"no issuer":          browser("  host: ilekun.example\n  trusted_proxy_ips: [10.0.0.1]\n"),
		"http issuer":        browser("  host: ilekun.example\n  issuer: http://id.example\n  trusted_proxy_ips: [10.0.0.1]\n"),
		"issuer userinfo":    browser("  host: ilekun.example\n  issuer: https://u@id.example\n  trusted_proxy_ips: [10.0.0.1]\n"),
		"issuer query":       browser("  host: ilekun.example\n  issuer: https://id.example?x=1\n  trusted_proxy_ips: [10.0.0.1]\n"),
		"bad group":          browser("  host: ilekun.example\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n  allowed_groups: ['admins team']\n"),
		"empty group":        browser("  host: ilekun.example\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n  allowed_groups: ['']\n"),
		"no browser":         base["server"],
		"retired operator":   base["server"] + base["op"] + "operator:\n  trusted_proxy_networks: [10.0.0.0/8]\n  allowed_subjects: [op]\n",
		"retired header":     base["server"] + "browser:\n  host: ilekun.example\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n  identity_header: X-Forwarded-User\n",
		"nebartva no url":    base["server"] + base["op"] + "nebartva:\n  service_id: ilekun\n",
		"nebartva http":      base["server"] + base["op"] + "nebartva:\n  authority_url: http://nebartva.example\n",
		"bad prefix":         base["server"] + base["op"] + "nebartva:\n  authority_url: https://n.example\n  agent_id_prefix: ilekun\n",
		"bad service id":     base["server"] + base["op"] + "nebartva:\n  authority_url: https://n.example\n  service_id: Ilekun\n",
		"callback alone":     base["server"] + base["op"] + "nebartva:\n  authority_url: https://n.example\n  validation_token: x\n",
		"same tokens":        base["server"] + base["op"] + "nebartva:\n  authority_url: https://n.example\n  service_token: x\n  validation_token: x\n",
		"relative ca_file":   base["server"] + base["op"] + "nebartva:\n  authority_url: https://n.example\n  ca_file: ca.pem\n",
		"relative cache dir": "server:\n  public_origin: https://ilekun.example\n  data_dir: /data\n  cache_dir: cache\n" + base["op"],
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(doc)); err == nil {
				t.Fatalf("accepted:\n%s", doc)
			}
		})
	}
}

func TestParseRejectsOversized(t *testing.T) {
	if _, err := Parse(make([]byte, maxConfigBytes+1)); err == nil {
		t.Fatal("oversized accepted")
	}
}

func TestLoadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestSecretsNeverPrinted(t *testing.T) {
	cfg, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	var outputs []string
	outputs = append(outputs, fmt.Sprintf("%v %+v %#v %s", cfg, *cfg.Nebartva, *cfg.Nebartva, cfg.Nebartva.ServiceToken))
	j, _ := json.Marshal(cfg)
	outputs = append(outputs, string(j))
	y, _ := yaml.Marshal(cfg)
	outputs = append(outputs, string(y))
	var logged strings.Builder
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("cfg", "token", cfg.Nebartva.ServiceToken, "nebartva", cfg.Nebartva)
	outputs = append(outputs, logged.String())
	for _, out := range outputs {
		if strings.Contains(out, "svc-secret-value") || strings.Contains(out, "callback-secret-value") {
			t.Fatalf("secret leaked: %s", out)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{"localhost": true, "127.0.0.1": true, "127.9.9.9": true, "::1": true, "10.0.0.1": false, "example.com": false} {
		if IsLoopbackHost(host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
}

func TestBrowserAllowedGroups(t *testing.T) {
	base := "server:\n  public_origin: https://ilekun.example\n  data_dir: /data\nbrowser:\n  host: ilekun.example\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n"
	// Empty or missing allowed_groups is valid configuration that admits
	// nobody; the UI logs that at startup.
	for _, doc := range []string{base, base + "  allowed_groups: []\n"} {
		cfg, err := Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Browser.AllowedGroups) != 0 {
			t.Fatalf("groups: %v", cfg.Browser.AllowedGroups)
		}
	}
	groups := make([]string, 33)
	for i := range groups {
		groups[i] = fmt.Sprintf("g%d", i)
	}
	if _, err := Parse([]byte(base + "  allowed_groups: [" + strings.Join(groups, ", ") + "]\n")); err == nil {
		t.Fatal("33 groups accepted")
	}
	if _, err := Parse([]byte(base + "  allowed_groups: [" + strings.Join(groups[:32], ", ") + "]\n")); err != nil {
		t.Fatalf("32 groups rejected: %v", err)
	}
}
