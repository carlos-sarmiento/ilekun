package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestRejectedOriginNeverReachesStderr runs the real binary (main, which
// prints the startup error to stderr) with a public_origin that carries a
// dummy credential in each place a pasted URL can, and checks the sentinel
// never appears in what an operator would see in container logs. A host
// that is merely respelled is not covered: the suggestion has to name the
// corrected host, and a host name is not a secret.
func TestRejectedOriginNeverReachesStderr(t *testing.T) {
	if os.Getenv("ILEKUN_REDACTION_CHILD") == "1" {
		os.Args = []string{"ilekun", "-config", os.Getenv("ILEKUN_REDACTION_CONFIG")}
		main()
		return
	}
	const sentinel = "s3cr3t-SENTINEL-7c1f"
	for name, origin := range map[string]string{
		"userinfo":         "https://user:" + sentinel + "@ilekun.example",
		"query":            "https://ilekun.example/?token=" + sentinel,
		"fragment":         "https://ilekun.example/#" + sentinel,
		"path":             "https://ilekun.example/" + sentinel,
		"host":             "https://" + sentinel + ".0x1",
		"unicode host":     "https://" + sentinel + "-é.example",
		"browser.host too": "https://ilekun.example",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			host := "ilekun.example"
			if name == "browser.host too" {
				host = sentinel + ".example"
			}
			cfg := "server:\n  public_origin: '" + origin + "'\n  data_dir: " + filepath.Join(dir, "data") +
				"\nbrowser:\n  host: '" + host + "'\n  issuer: https://id.example\n  trusted_proxy_ips: [127.0.0.1]\n"
			path := filepath.Join(dir, "config.yaml")
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestRejectedOriginNeverReachesStderr$")
			cmd.Env = append(os.Environ(), "ILEKUN_REDACTION_CHILD=1", "ILEKUN_REDACTION_CONFIG="+path)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("config accepted:\n%s", out)
			}
			if !strings.Contains(string(out), "ilekun:") || !strings.Contains(string(out), "browser.host") && !strings.Contains(string(out), "public_origin") {
				t.Fatalf("no startup error printed:\n%s", out)
			}
			if strings.Contains(strings.ToLower(string(out)), strings.ToLower(sentinel)) {
				t.Fatalf("stderr discloses the rejected value:\n%s", out)
			}
		})
	}
}
