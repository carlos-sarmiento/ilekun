package nebartva

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestNewDefaultsAndValidation(t *testing.T) {
	client, err := New(Config{URL: "https://nebartva.example.test/"}, testKey("ilekun"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := client.cfg
	if cfg.ServiceID != "ilekun" || cfg.IssuerID != "ilekun" || cfg.SignerID != "ilekun" || cfg.RelayID != "ilekun" || cfg.RuntimeID != "ilekun" || cfg.AgentIDPrefix != "ilekun." {
		t.Fatalf("defaults=%+v", cfg)
	}
	if cfg.URL != "https://nebartva.example.test" || client.AuthorityURL() != "https://nebartva.example.test/mcp" {
		t.Fatalf("url=%q authority=%q", cfg.URL, client.AuthorityURL())
	}
	if client.Configured() {
		t.Fatal("configured without a service token")
	}
	if !client.PublicKey().Equal(testKey("ilekun").Public()) || client.ServiceID() != "ilekun" {
		t.Fatal("accessors")
	}

	bad := map[string]Config{
		"service id":    {ServiceID: "Ilekun"},
		"signer id":     {SignerID: "a b"},
		"runtime id":    {RuntimeID: strings.Repeat("r", 65)},
		"prefix":        {AgentIDPrefix: "ilekun"},
		"prefix dots":   {AgentIDPrefix: "a.b."},
		"url scheme":    {URL: "ftp://nebartva"},
		"url user":      {URL: "https://user@nebartva"},
		"url query":     {URL: "https://nebartva/?q"},
		"token space":   {URL: "https://nebartva", ServiceToken: "a b"},
		"callback line": {ValidationToken: "a\nb"},
	}
	for name, cfg := range bad {
		if _, err := New(cfg, testKey("ilekun")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(Config{}, ed25519.PrivateKey("short")); err == nil {
		t.Error("short key accepted")
	}
}

func TestIsTokenPrincipalID(t *testing.T) {
	client := newTestClient(t, "")
	for id, want := range map[string]bool{
		"ilekun.clover-laptop":              true,
		"ilekun.a":                          true,
		"ilekun.":                           false,
		"ilekun.Claude":                     false,
		"ilekun.a_b":                        false,
		"orbit":                             false,
		"other.claude":                      false,
		"ilekun." + strings.Repeat("a", 65): false,
		"ilekun.clover-laptop.x":            false,
		"ilekunx.claude":                    false,
		"ilekun." + strings.Repeat("a", 64): true,
	} {
		if got := client.IsTokenPrincipalID(id); got != want {
			t.Errorf("IsTokenPrincipalID(%q)=%v", id, got)
		}
	}
}
