package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/carlos-sarmiento/ilekun/internal/auth/bearer"
	"github.com/carlos-sarmiento/ilekun/internal/config"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

// EngineFactory builds the MCP engine. internal/mcp provides
// New(core.EngineOptions) (core.Engine, error).
type EngineFactory func(core.EngineOptions) (core.Engine, error)

// newEngine is the MCP engine constructor.
var newEngine EngineFactory = mcp.New

// GrantDirectory is the catalog plus the identity lookup the management
// grants are validated against.
type GrantDirectory interface {
	core.Catalog
	LookupIdentity(ctx context.Context, id string) (store.Identity, error)
}

// NebartvaDeps is what the Nebartva integration receives from the platform.
type NebartvaDeps struct {
	Config *config.NebartvaConfig
	// PublicOrigin is Ilekun's public origin, e.g. https://ilekun.example.test.
	PublicOrigin string
	// SigningKey is Ilekun's issuer, signer and relay key (signing.key).
	SigningKey ed25519.PrivateKey
	// Tokens resolves bearer tokens to token principals.
	Tokens core.TokenDirectory
	// Catalog answers "does this server or identity exist" for the
	// validation callback. Built-in aliases are store.BuiltinManage and
	// store.BuiltinNebartva.
	Catalog GrantDirectory
	Logger  *slog.Logger
}

// NebartvaComponents is what the Nebartva integration supplies. A nil field
// falls back to the bearer-only behavior.
type NebartvaComponents struct {
	// Authenticator verifies agent attestations and token principals and
	// makes grant decisions.
	Authenticator core.Authenticator
	// Attester signs requests to nebartva kind upstreams.
	Attester core.Attester
	// AuthorityProxy feeds the built-in "nebartva" server.
	AuthorityProxy core.AuthorityProxy
	// ValidateHandler serves POST /.well-known/nebartva/validate (design
	// 6.2).
	ValidateHandler http.Handler
	// RevocationHandler serves POST /.well-known/nebartva/revocations.
	RevocationHandler http.Handler
	// Builtin is the "nebartva" grant-tools built-in, visible to every token
	// principal and to no agent.
	Builtin core.Builtin
	// Directory answers which agents Nebartva registers: the
	// operator console registers and deregisters agents, and Ilekun reads
	// them instead of keeping a list. Nil when Nebartva is not integrated at
	// all, which denies every agent identity rather than allowing an
	// unverified one.
	Directory core.AgentDirectory
	// Gateway is Ilekun's discovery identity, ilekun.gateway, which
	// Attester signs for.
	Gateway core.Principal
}

// NebartvaFactory builds the Nebartva integration.
type NebartvaFactory func(NebartvaDeps) (NebartvaComponents, error)

// newNebartva builds the Nebartva components when the config has a
// nebartva section. It is set in nebartva_wiring.go.
var newNebartva NebartvaFactory

// platformAuth resolves the authentication components, applying the
// bearer-only fallbacks for anything Nebartva does not supply.
func platformAuth(cfg *config.Config, deps NebartvaDeps, log *slog.Logger) (NebartvaComponents, error) {
	var c NebartvaComponents
	switch {
	case !cfg.NebartvaConfigured():
		log.Warn("Nebartva is not configured: token principals only; agent attestations, granted servers, nebartva servers and management changes fail closed")
	case newNebartva == nil:
		log.Warn("Nebartva is configured but this binary has no Nebartva integration; running bearer-only and failing closed")
	default:
		var err error
		if c, err = newNebartva(deps); err != nil {
			return NebartvaComponents{}, err
		}
	}
	if c.Authenticator == nil {
		c.Authenticator = bearer.New(deps.Tokens)
	}
	if c.Attester == nil {
		c.Attester = bearer.Unavailable{}
	}
	return c, nil
}

// lateEngine lets the management built-in use the engine's health, checks
// and tool listings although the engine is built after the built-in.
type lateEngine struct {
	engine atomic.Pointer[core.Engine]
}

func (l *lateEngine) set(e core.Engine) { l.engine.Store(&e) }

func (l *lateEngine) Health() []core.ServerHealth {
	if e := l.engine.Load(); e != nil {
		return (*e).Health()
	}
	return nil
}

func (l *lateEngine) CheckHealth(ctx context.Context, alias string) (core.ServerHealth, error) {
	if e := l.engine.Load(); e != nil {
		return (*e).CheckHealth(ctx, alias)
	}
	return core.ServerHealth{}, errors.New("the MCP engine is not running")
}

func (l *lateEngine) ToolListing(alias string) (core.ToolListing, bool) {
	if e := l.engine.Load(); e != nil {
		return (*e).ToolListing(alias)
	}
	return core.ToolListing{}, false
}

// passThroughEnv lists the only process variables stdio children inherit.
// Everything else, in particular config-bootstrap secrets, stays out.
var passThroughEnv = []string{
	"TZ", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "NODE_OPTIONS",
	"UV_PYTHON", "UV_PYTHON_PREFERENCE", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "npm_config_registry",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
}

const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// stdioBaseEnv builds the environment every stdio child starts from, with
// HOME and the npm and uv caches under cacheDir, and creates those
// directories.
func stdioBaseEnv(cacheDir string) ([]string, error) {
	home := filepath.Join(cacheDir, "home")
	dirs := map[string]string{
		"HOME":                  home,
		"XDG_CACHE_HOME":        filepath.Join(cacheDir, "xdg"),
		"XDG_CONFIG_HOME":       filepath.Join(home, ".config"),
		"XDG_DATA_HOME":         filepath.Join(home, ".local", "share"),
		"npm_config_cache":      filepath.Join(cacheDir, "npm"),
		"UV_CACHE_DIR":          filepath.Join(cacheDir, "uv"),
		"UV_TOOL_DIR":           filepath.Join(cacheDir, "uv-tools"),
		"UV_PYTHON_INSTALL_DIR": filepath.Join(cacheDir, "uv-python"),
	}
	path := os.Getenv("PATH")
	if path == "" {
		path = defaultPath
	}
	env := []string{"PATH=" + path, "LANG=C.UTF-8", "TMPDIR=" + os.TempDir(), "npm_config_update_notifier=false", "NO_UPDATE_NOTIFIER=1"}
	for name, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		env = append(env, name+"="+dir)
	}
	for _, name := range passThroughEnv {
		if v, ok := os.LookupEnv(name); ok && !strings.ContainsRune(v, 0) {
			env = append(env, name+"="+v)
		}
	}
	return env, nil
}
