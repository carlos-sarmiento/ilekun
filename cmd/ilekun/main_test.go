package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/auth/bearer"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/stubengine"
)

func writeConfig(t *testing.T, extra string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	path := filepath.Join(dir, "config.yaml")
	cfg := `
server:
  bind: 127.0.0.1:0
  public_origin: http://127.0.0.1:8690
  data_dir: ` + data + `
browser:
  host: 127.0.0.1:8690
  issuer: https://id.example
  trusted_proxy_ips: [127.0.0.1]
  allowed_groups: [admins]
` + extra
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, data
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func start(t *testing.T, path string) (string, *syncBuffer, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	out := &syncBuffer{}
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"-config", path}, out, io.Discard, ready) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("run exited: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("not ready")
	}
	return "http://" + addr, out, func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("run: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Error("shutdown hung")
		}
	}
}

func TestRunServesRoutes(t *testing.T) {
	path, data := writeConfig(t, "")
	base, out, stop := start(t, path)
	defer stop()

	resp, err := http.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != `{"status":"ok"}` {
		t.Fatalf("healthz: %d %s", resp.StatusCode, body)
	}
	resp, _ = http.Post(base+"/mcp", "application/json", strings.NewReader(`{}`))
	resp.Body.Close()
	// The engine answers an unauthenticated request with a Bearer challenge.
	if resp.StatusCode != 401 || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("unauthenticated mcp: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	resp, _ = http.Post(base+"/.well-known/nebartva/validate", "application/json", strings.NewReader(`{}`))
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("validate without nebartva: %d", resp.StatusCode)
	}
	// The UI refuses requests without a verified gateway identity.
	resp, _ = http.Get(base + "/servers")
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("ui without operator: %d", resp.StatusCode)
	}
	if !strings.Contains(out.String(), "ilekun signing public key (ed25519, base64url): ") {
		t.Fatalf("public key not printed: %q", out.String())
	}
	for _, name := range []string{"credentials.key", "signing.key", "ilekun.db", "cache/home", "cache/npm", "cache/uv"} {
		if _, err := os.Stat(filepath.Join(data, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestRunRejectsBadConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte("server: {}\n"), 0o600)
	if err := run(context.Background(), []string{"-config", path}, io.Discard, io.Discard, nil); err == nil {
		t.Fatal("bad config accepted")
	}
	if err := run(context.Background(), []string{"extra"}, io.Discard, io.Discard, nil); err == nil {
		t.Fatal("extra arguments accepted")
	}
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-version"}, &out, io.Discard, nil); err != nil || strings.TrimSpace(out.String()) != version {
		t.Fatalf("version: %q %v", out.String(), err)
	}
}

type fakeBuiltin struct{ core.Builtin }

func (fakeBuiltin) Alias() string { return "nebartva" }

func TestNebartvaWiring(t *testing.T) {
	var captured core.EngineOptions
	oldEngine, oldNebartva := newEngine, newNebartva
	t.Cleanup(func() { newEngine, newNebartva = oldEngine, oldNebartva })
	newEngine = func(o core.EngineOptions) (core.Engine, error) {
		captured = o
		return stubengine.New(o)
	}
	var deps NebartvaDeps
	newNebartva = func(d NebartvaDeps) (NebartvaComponents, error) {
		deps = d
		return NebartvaComponents{
			ValidateHandler:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"valid":true}`)) }),
			RevocationHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }),
			Builtin:           fakeBuiltin{},
		}, nil
	}
	path, _ := writeConfig(t, "nebartva:\n  authority_url: https://nebartva.example\n")
	base, _, stop := start(t, path)
	defer stop()

	// The validation path reaches the handler without the operator UI's
	// identity-header check.
	resp, err := http.Post(base+"/.well-known/nebartva/validate", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]bool
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if !got["valid"] {
		t.Fatal("validate handler not wired at /.well-known/nebartva/validate")
	}
	// The retired /grants/validate path falls through to the operator UI,
	// which refuses a request without a verified gateway identity.
	resp, err = http.Post(base+"/grants/validate", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	got = nil
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || got["valid"] {
		t.Fatalf("retired /grants/validate: %d %v", resp.StatusCode, got)
	}
	resp, err = http.Post(base+"/.well-known/nebartva/revocations", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revocation handler not wired: %d", resp.StatusCode)
	}
	if deps.Config == nil || deps.Config.ServiceID != "ilekun" || len(deps.SigningKey) == 0 || deps.Tokens == nil || deps.Catalog == nil {
		t.Fatalf("deps: %+v", deps)
	}
	if len(captured.Builtins) != 2 || captured.Builtins[0].Alias() != "ilekun" || captured.Builtins[1].Alias() != "nebartva" {
		t.Fatalf("builtins: %+v", captured.Builtins)
	}
	// Components the integration leaves nil fall back to bearer-only.
	if _, ok := captured.Auth.(*bearer.Authenticator); !ok {
		t.Fatalf("auth fallback: %T", captured.Auth)
	}
	if _, ok := captured.Attester.(bearer.Unavailable); !ok {
		t.Fatalf("attester fallback: %T", captured.Attester)
	}
	if len(captured.StateKey) != 32 || captured.DataDir == "" || captured.Version != version || captured.Catalog == nil || captured.Sessions == nil || captured.Tasks == nil || captured.Activity == nil {
		t.Fatalf("engine options incomplete: %+v", captured)
	}
	env := strings.Join(captured.StdioBaseEnv, "\n")
	for _, want := range []string{"HOME=", "npm_config_cache=", "UV_CACHE_DIR=", "PATH="} {
		if !strings.Contains(env, want) {
			t.Fatalf("stdio env lacks %s: %s", want, env)
		}
	}
}

func TestStdioEnvExcludesSecrets(t *testing.T) {
	t.Setenv("BOOTSTRAP_INIT_TOKEN_FILE", "/run/secrets/bootstrap-token")
	t.Setenv("BOOTSTRAP_SECRET", "x")
	t.Setenv("TZ", "UTC")
	env, err := stdioBaseEnv(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "BOOTSTRAP") {
		t.Fatalf("bootstrap variables leak to stdio children: %s", joined)
	}
	if !strings.Contains(joined, "TZ=UTC") {
		t.Fatal("allowlisted variable missing")
	}
}
