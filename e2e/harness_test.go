//go:build e2e

// Package e2e runs Ilekun end to end: the real ilekun binary, the real
// Nebartva authority, and fixture MCP servers written with the official Go
// SDK. See README.md for prerequisites and how to run it.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

const (
	// Ilekun's and Nebartva's operator UIs see the auth gateway's verified
	// human headers.
	operatorIssuer    = "https://id.example.test"
	operatorGatewayID = "5d0b8e1c-2f3a-4b6c-8d9e-0a1b2c3d4e5f"
	operatorSessionID = "ZTJlLW9wZXJhdG9yLXNlc3Npb24"
	nebartvaHost      = "nebartva.example.test"
	nebartvaOrigin    = "https://nebartva.example.test"
	agentID           = "agent-a"
	agentRuntime      = "agent-runtime"
	agentSignerID     = "host-signer"
	vaultServiceID    = "vault"
	publicKeyLinePre  = "ilekun signing public key (ed25519, base64url): "
)

// lockedBuffer collects a child's output.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// binaries are built once per test binary.
type binaries struct {
	ilekun, nebartva, stdio string
	// authorityRelay: this Nebartva accepts a relayed attestation on its
	// authority MCP, so agent-a's grant tools work through Ilekun.
	authorityRelay bool
	skip           string
	err            error
}

var (
	buildOnce sync.Once
	built     binaries
)

func repoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(file))
}

// lowPriority runs a build at the lowest CPU and I/O priority when nice and
// ionice exist.
func lowPriority(name string, args ...string) *exec.Cmd {
	argv := append([]string{name}, args...)
	if _, err := exec.LookPath("ionice"); err == nil {
		argv = append([]string{"ionice", "-c", "3"}, argv...)
	}
	if _, err := exec.LookPath("nice"); err == nil {
		argv = append([]string{"nice", "-n", "19"}, argv...)
	}
	return exec.Command(argv[0], argv[1:]...)
}

func goBuild(dir, out string, args ...string) error {
	cmd := lowPriority("go", append([]string{"build", "-o", out}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build %v in %s: %v\n%s", args, dir, err, output)
	}
	return nil
}

// buildBinaries builds ilekun from this repository, nebartva from
// NEBARTVA_REPO's NEBARTVA_REF (default a sibling nebartva checkout at main) or
// NEBARTVA_SRC, and the stdio fixture,
// unless ILEKUN_BIN or NEBARTVA_BIN name prebuilt binaries.
func buildBinaries() binaries {
	buildOnce.Do(func() {
		if _, err := exec.LookPath("unshare"); err != nil {
			built.skip = "unshare is not installed; Nebartva needs a private /run"
			return
		}
		if err := exec.Command("unshare", "--user", "--map-root-user", "--mount", "true").Run(); err != nil {
			built.skip = "unprivileged user namespaces are unavailable: " + err.Error()
			return
		}
		dir, err := os.MkdirTemp("", "ilekun-e2e-bin-")
		if err != nil {
			built.err = err
			return
		}
		built.ilekun = os.Getenv("ILEKUN_BIN")
		if built.ilekun == "" {
			built.ilekun = filepath.Join(dir, "ilekun")
			if built.err = goBuild(repoRoot(), built.ilekun, "-ldflags=-X main.version=e2e", "./cmd/ilekun"); built.err != nil {
				return
			}
		}
		built.nebartva = os.Getenv("NEBARTVA_BIN")
		built.authorityRelay = os.Getenv("NEBARTVA_AUTHORITY_RELAY") == "1"
		if built.nebartva == "" {
			src := os.Getenv("NEBARTVA_SRC")
			if src == "" {
				// Build the committed branch tip, not the checkout's working
				// tree, so work in progress there does not leak in.
				if src, built.skip, built.err = exportNebartva(dir); built.skip != "" || built.err != nil {
					return
				}
			}
			if _, err := os.Stat(filepath.Join(src, "cmd", "nebartva")); err != nil {
				built.skip = "no Nebartva source at " + src
				return
			}
			built.authorityRelay = hasAuthorityRelay(src)
			built.nebartva = filepath.Join(dir, "nebartva")
			if built.err = goBuild(src, built.nebartva, "./cmd/nebartva"); built.err != nil {
				return
			}
		}
		built.stdio = filepath.Join(dir, "e2e-stdio")
		built.err = goBuild(repoRoot(), built.stdio, "-tags", "e2e", "./e2e/cmd/e2e-stdio")
	})
	return built
}

// hasAuthorityRelay reports whether the Nebartva source reserves the
// authority's service ID "nebartva", which comes with its authority MCP
// accepting Nebartva-Request. Older ones reject "nebartva" in
// allowed_services, so the configuration only lists it when this is true.
func hasAuthorityRelay(src string) bool {
	data, err := os.ReadFile(filepath.Join(src, "internal", "domain", "domain.go"))
	return err == nil && bytes.Contains(data, []byte("AuthorityServiceID"))
}

// exportNebartva extracts NEBARTVA_REF (default main) of the repository at
// NEBARTVA_REPO (default a sibling nebartva checkout) into dir.
func exportNebartva(dir string) (src, skip string, err error) {
	repo := os.Getenv("NEBARTVA_REPO")
	if repo == "" {
		// A Nebartva checkout next to this repository; tests run in e2e/.
		repo = filepath.Join("..", "..", "nebartva")
	}
	ref := os.Getenv("NEBARTVA_REF")
	if ref == "" {
		ref = "main"
	}
	if err := exec.Command("git", "-C", repo, "rev-parse", "--verify", "--quiet", ref+"^{commit}").Run(); err != nil {
		return "", "no Nebartva ref " + ref + " in " + repo + " (set NEBARTVA_REPO/NEBARTVA_REF, NEBARTVA_SRC or NEBARTVA_BIN)", nil
	}
	src = filepath.Join(dir, "nebartva-src")
	if err := os.MkdirAll(src, 0o700); err != nil {
		return "", "", err
	}
	archive := exec.Command("sh", "-c", `git -C "$1" archive --format=tar "$2" | tar -x -C "$3"`, "sh", repo, ref, src)
	if output, err := archive.CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("exporting %s of %s: %v\n%s", ref, repo, err, output)
	}
	return src, "", nil
}

func newKey(t testing.TB) ed25519.PrivateKey {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func publicKey(key ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

func randomSecret(t testing.TB) string {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(value)
}

func freeAddr(t testing.TB) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

// Env is one running environment: Nebartva, Ilekun and the fixtures.
type Env struct {
	t   *testing.T
	dir string
	bin binaries

	tokens   map[string]string
	agentKey ed25519.PrivateKey // agent-a's identity key
	arkKey   ed25519.PrivateKey // agent-a's local request signer key
	// agentChannel is the approval channel agent-a's session assertion names,
	// when Nebartva reads one there (bin.authorityRelay).
	agentChannel *mint.Channel

	// Nebartva
	nbPublic  string // public listener: authority MCP and operator API
	nbService string // service listener: /v1/
	nbFront   *httptest.Server
	nbLog     *lockedBuffer
	// authority records the headers of requests to Nebartva's authority
	// MCP that came through the front, that is, from Ilekun.
	authority *headerLog

	// Ilekun
	ilekunAddr   string
	ilekunURL    string
	ilekunTLS    *httptest.Server // HTTPS front for Nebartva's callback
	ilekunConfig string
	ilekunData   string
	ilekunPub    string
	ilekunLog    *lockedBuffer
	ilekun       *process
	certFile     string

	fx *fixtures
}

// process is a supervised child.
type process struct {
	cmd    *exec.Cmd
	exited chan error
}

func (p *process) stop() error {
	if p == nil {
		return nil
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-p.exited:
		return err
	case <-time.After(20 * time.Second):
		_ = p.cmd.Process.Kill()
		return errors.New("killed after 20s without exiting")
	}
}

// startEnv starts everything. It skips the test when the prerequisites are
// missing.
func startEnv(t *testing.T) *Env {
	bin := buildBinaries()
	if bin.skip != "" {
		t.Skip(bin.skip)
	}
	if bin.err != nil {
		t.Fatal(bin.err)
	}
	e := &Env{t: t, dir: t.TempDir(), bin: bin, tokens: map[string]string{}, agentKey: newKey(t), arkKey: newKey(t),
		nbLog: &lockedBuffer{}, ilekunLog: &lockedBuffer{}, authority: &headerLog{}}
	if bin.authorityRelay {
		e.agentChannel = &mint.OperatorChannel
	}
	for _, name := range []string{"ilekun", "ilekun-callback", vaultServiceID, vaultServiceID + "-callback", lockerServiceID, lockerServiceID + "-callback"} {
		e.tokens[name] = randomSecret(t)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("ilekun log (tail):\n%s", tail(e.ilekunLog.String(), 12000))
			t.Logf("nebartva log (tail):\n%s", tail(e.nbLog.String(), 8000))
		}
	})

	publicBind, serviceBind := freeAddr(t), freeAddr(t)
	e.nbPublic, e.nbService = "http://"+publicBind, "http://"+serviceBind
	e.ilekunAddr = freeAddr(t)
	e.ilekunURL = "http://" + e.ilekunAddr

	// A reverse proxy routes /v1/ to Nebartva's service listener and /mcp to its
	// public one under a single host; this front does the same for Ilekun.
	front := http.NewServeMux()
	serviceURL, _ := url.Parse(e.nbService)
	publicURL, _ := url.Parse(e.nbPublic)
	front.Handle("/v1/", httputil.NewSingleHostReverseProxy(serviceURL))
	authorityProxy := httputil.NewSingleHostReverseProxy(publicURL)
	front.Handle("/mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.authority.add(r.Header)
		authorityProxy.ServeHTTP(w, r)
	}))
	// Nebartva's service API is HTTPS only for its resource services, so the
	// front serves TLS with the shared httptest certificate Ilekun trusts.
	e.nbFront = httptest.NewTLSServer(front)
	t.Cleanup(e.nbFront.Close)

	// Nebartva calls validation URLs over HTTPS only. Ilekun's goes through
	// this front, which forwards everything, so /mcp works through it too.
	ilekunTarget, _ := url.Parse(e.ilekunURL)
	e.ilekunTLS = httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(ilekunTarget))
	t.Cleanup(e.ilekunTLS.Close)
	e.certFile = filepath.Join(e.dir, "httptest.pem")
	// Every httptest TLS server presents the same certificate.
	if err := os.WriteFile(e.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.ilekunTLS.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	e.fx = startFixtures(t, e)

	e.ilekunData = filepath.Join(e.dir, "ilekun-data")
	if err := os.MkdirAll(e.ilekunData, 0o700); err != nil {
		t.Fatal(err)
	}
	e.writeIlekunConfig()
	e.startIlekun()
	t.Cleanup(func() { _ = e.ilekun.stop() })
	e.startNebartva(publicBind, serviceBind)
	return e
}

// headerLog keeps request headers in arrival order.
type headerLog struct {
	mu      sync.Mutex
	headers []http.Header
}

func (l *headerLog) add(h http.Header) {
	l.mu.Lock()
	l.headers = append(l.headers, h.Clone())
	l.mu.Unlock()
}

func (l *headerLog) all() []http.Header {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]http.Header(nil), l.headers...)
}

func tail(s string, n int) string {
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

func (e *Env) writeIlekunConfig() {
	config := fmt.Sprintf(`server:
  bind: %q
  public_origin: %q
  data_dir: %q
nebartva:
  authority_url: %q
  # Ilekun trusts only the pinned roots plus ca_file for the authority, not
  # SSL_CERT_FILE, so the httptest front's certificate goes here.
  ca_file: %q
  service_id: ilekun
  service_token: %q
  validation_token: %q
  issuer_id: ilekun
  signer_id: ilekun
  relay_id: ilekun
  agent_id_prefix: "ilekun."
browser:
  host: %q
  issuer: %q
  trusted_proxy_ips: [127.0.0.1]
  allowed_groups: [admins]
`, e.ilekunAddr, e.ilekunURL, e.ilekunData, e.nbFront.URL, e.certFile, e.tokens["ilekun"], e.tokens["ilekun-callback"], e.ilekunAddr, operatorIssuer)
	e.ilekunConfig = filepath.Join(e.dir, "ilekun.yaml")
	if err := os.WriteFile(e.ilekunConfig, []byte(config), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// startIlekun starts the ilekun binary and waits for /healthz. It reads
// the signing public key from stdout and checks it is stable across
// restarts.
func (e *Env) startIlekun() {
	t := e.t
	cmd := exec.Command(e.bin.ilekun, "-config", e.ilekunConfig)
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+e.certFile)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = e.ilekunLog
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &process{cmd: cmd, exited: make(chan error, 1)}
	keys := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			fmt.Fprintln(e.ilekunLog, "[stdout] "+line)
			if key, ok := strings.CutPrefix(line, publicKeyLinePre); ok {
				select {
				case keys <- strings.TrimSpace(key):
				default:
				}
			}
		}
	}()
	go func() { p.exited <- cmd.Wait() }()
	e.ilekun = p

	select {
	case key := <-keys:
		if e.ilekunPub != "" && key != e.ilekunPub {
			t.Fatalf("signing key changed across restart: %s then %s", e.ilekunPub, key)
		}
		e.ilekunPub = key
	case err := <-p.exited:
		t.Fatalf("ilekun exited before printing its key: %v\n%s", err, e.ilekunLog.String())
	case <-time.After(30 * time.Second):
		t.Fatalf("ilekun printed no signing key\n%s", e.ilekunLog.String())
	}
	waitHealthy(t, e.ilekunURL+"/healthz", p.exited, e.ilekunLog)
}

// restartIlekun stops Ilekun with SIGTERM and starts it again on the same
// address and data directory.
func (e *Env) restartIlekun() {
	if err := e.ilekun.stop(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			e.t.Fatalf("stopping ilekun: %v", err)
		}
		e.t.Logf("ilekun exit status on SIGTERM: %v", err)
	}
	e.startIlekun()
}

func waitHealthy(t *testing.T, healthURL string, exited <-chan error, log *lockedBuffer) {
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case err := <-exited:
			t.Fatalf("process exited: %v\n%s", err, log.String())
		default:
		}
		response, err := http.Get(healthURL)
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not become healthy\n%s", healthURL, log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (e *Env) startNebartva(publicBind, serviceBind string) {
	t := e.t
	config := fmt.Sprintf(`server:
  public_bind: %q
  service_bind: %q
  data_dir: %q
  public_origin: %q
identity:
  token_max_age: 1h
  future_clock_skew: 30s
  session_fingerprint_key: %q
request_attestation:
  future_clock_skew: 5s
  replay_fingerprint_key: %q
  signers:
    - id: %s
      enabled: true
      public_keys: [%q]
      allowed_agents: [%s]
      allowed_runtimes: [%s]
    - id: ilekun
      enabled: true
      public_keys: [%q]
      allowed_agents: []
      allowed_runtimes: [ilekun]
      allow_relay: true
requests:
  lifetime: 24h
  maximum_purpose_bytes: 1000
  maximum_payload_bytes: 16384
  maximum_payload_depth: 16
  maximum_approval_options: 8
  validation_timeout: 10s
audit:
  authorization_retention: 2160h
  prune_batch_size: 100
browser:
  host: %q
  issuer: %q
  trusted_proxy_ips: [127.0.0.1]
  allowed_groups: [admins]
channels: {}
agents:
  - id: %s
    enabled: true
    public_keys: [%q]
  # Registered only so the identity tools have a second agent to give state
  # to (scenario d3): Ilekun reads its agents from Nebartva.
  - id: %s
    enabled: true
    public_keys: [%q]
principal_issuers:
  - id: ilekun
    enabled: true
    public_keys: [%q]
    agent_id_prefix: "ilekun."
    runtime_id: ilekun
services:
  - id: ilekun
    display_name: Ilekun MCP gateway
    enabled: true
    # Ilekun reads its agents from GET /v1/agents.
    list_agents: true
    # Ilekun asks for the principal on denials to name who was refused.
    expose_principal_on_denial: true
    service_tokens: [%q]
    callback_origin: %q
    validation_callback_token: %q
  - id: %s
    display_name: Nebartva-aware vault fixture
    enabled: true
    service_tokens: [%q]
    callback_origin: %q
    validation_callback_token: %q
  - id: %s
    display_name: Nebartva-aware fixture whose listing needs a grant
    enabled: true
    service_tokens: [%q]
    callback_origin: %q
    validation_callback_token: %q
`, publicBind, serviceBind, filepath.Join(e.dir, "nebartva-data"), nebartvaOrigin,
		randomSecret(t), randomSecret(t),
		agentSignerID, publicKey(e.arkKey), agentID, agentRuntime,
		e.ilekunPub,
		nebartvaHost, operatorIssuer,
		agentID, publicKey(e.agentKey),
		madeAgent, publicKey(e.agentKey),
		e.ilekunPub,
		e.tokens["ilekun"], e.ilekunTLS.URL, e.tokens["ilekun-callback"],
		vaultServiceID, e.tokens[vaultServiceID], e.fx.vault.callbackOrigin(), e.tokens[vaultServiceID+"-callback"],
		lockerServiceID, e.tokens[lockerServiceID], e.fx.locker.callbackOrigin(), e.tokens[lockerServiceID+"-callback"])
	configPath := filepath.Join(e.dir, "nebartva.yaml")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	// Nebartva reads only /run/nebartva/config.yaml: give it a private /run.
	cmd := exec.Command("unshare", "--user", "--map-root-user", "--mount", "sh", "-c",
		`mount -t tmpfs tmpfs /run && mkdir -m 700 /run/nebartva && cp "$1" /run/nebartva/config.yaml && chmod 600 /run/nebartva/config.yaml && exec "$2"`,
		"sh", configPath, e.bin.nebartva)
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+e.certFile)
	cmd.Stdout, cmd.Stderr = e.nbLog, e.nbLog
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &process{cmd: cmd, exited: make(chan error, 1)}
	go func() { p.exited <- cmd.Wait() }()
	t.Cleanup(func() { _ = p.stop() })
	waitHealthy(t, e.nbService+"/healthz", p.exited, e.nbLog)
}

// do sends a request with the default client and returns status and body.
func do(t testing.TB, request *http.Request) (int, http.Header, []byte) {
	t.Helper()
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, response.Header, body
}

// engineReady reports whether /mcp is served by the real engine rather
// than the pre-engine 503 stub.
func (e *Env) engineReady() bool {
	request, _ := http.NewRequest(http.MethodPost, e.ilekunURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	request.Header.Set("Content-Type", "application/json")
	status, _, _ := do(e.t, request)
	return status != http.StatusServiceUnavailable
}

func (e *Env) requireEngine(t *testing.T) {
	t.Helper()
	if !e.engineReady() {
		t.Skip("/mcp is the pre-engine 503 stub; merge the MCP engine to run this scenario")
	}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func ctxTimeout(t testing.TB, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}
