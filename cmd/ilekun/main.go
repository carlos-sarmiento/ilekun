// Command ilekun is the Ilekun MCP gateway.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/builtin/manage"
	"github.com/carlos-sarmiento/ilekun/internal/config"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/httpserver"
	"github.com/carlos-sarmiento/ilekun/internal/secrets"
	"github.com/carlos-sarmiento/ilekun/internal/store"
	"github.com/carlos-sarmiento/ilekun/internal/ui"
)

// version is set at build time: -ldflags "-X main.version=2026.11.03".
var version = "dev"

const (
	defaultConfigPath = "/run/ilekun/config.yaml"
	databaseFile      = "ilekun.db"
	shutdownTimeout   = 15 * time.Second
	pruneInterval     = time.Hour
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "ilekun:", err)
		os.Exit(1)
	}
}

// run starts Ilekun and blocks until ctx ends. When ready is non-nil it
// receives the bound address once the listener is up.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, ready chan<- string) error {
	flags := flag.NewFlagSet("ilekun", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", defaultConfigPath, "path to the YAML configuration")
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return nil
	}

	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	log.Info("starting ilekun", "version", version, "bind", cfg.Server.Bind, "public_origin", cfg.Server.PublicOrigin, "nebartva", cfg.NebartvaConfigured())

	keys, err := secrets.LoadOrCreate(cfg.Server.DataDir)
	if err != nil {
		return err
	}
	publicKey := keys.SigningPublicKeyBase64URL()
	fmt.Fprintf(stdout, "ilekun signing public key (ed25519, base64url): %s\n", publicKey)
	log.Info("signing key loaded", "public_key", publicKey)

	st, err := store.Open(ctx, filepath.Join(cfg.Server.DataDir, databaseFile), store.Options{
		Sealer: keys.CredentialSealer(), AgentIDPrefix: cfg.AgentIDPrefix(), Logger: log.With("component", "store"),
	})
	if err != nil {
		return err
	}
	defer st.Close()

	baseEnv, err := stdioBaseEnv(cfg.Server.CacheDir)
	if err != nil {
		return fmt.Errorf("prepare stdio cache directories: %w", err)
	}

	nb, err := platformAuth(cfg, NebartvaDeps{
		Config: cfg.Nebartva, PublicOrigin: cfg.Server.PublicOrigin, SigningKey: keys.SigningKey(),
		Tokens: st, Catalog: st, Logger: log.With("component", "nebartva"),
	}, log)
	if err != nil {
		return fmt.Errorf("nebartva: %w", err)
	}

	late := &lateEngine{}
	builtins := []core.Builtin{manage.New(st, late, nb.Directory)}
	if nb.Builtin != nil {
		builtins = append(builtins, nb.Builtin)
	}
	engine, err := newEngine(core.EngineOptions{
		Catalog: st, Auth: nb.Authenticator, Attester: nb.Attester, Gateway: nb.Gateway, Sessions: st, Tasks: st, Activity: st, Listings: st,
		Builtins: builtins, StateKey: keys.StateKey(), DataDir: cfg.Server.DataDir, StdioBaseEnv: baseEnv,
		Name: "ilekun", Version: version, Logger: log.With("component", "mcp"),
	})
	if err != nil {
		return fmt.Errorf("mcp engine: %w", err)
	}
	late.set(engine)
	defer engine.Close()

	operatorUI, err := ui.New(ui.Options{
		Store: st, Config: cfg, Engine: engine, Agents: nb.Directory, CSRFKey: keys.CSRFKey(), SigningPublicKey: publicKey,
		Version: version, Logger: log.With("component", "ui"),
	})
	if err != nil {
		return err
	}
	handler := httpserver.Handler(httpserver.Options{
		MCP: engine.Handler(), GrantsValidate: nb.ValidateHandler, GrantsRevocations: nb.RevocationHandler, UI: operatorUI,
		TrustedProxies: cfg.TrustedProxies(), Origin: cfg.Origin(),
	})

	maintenance, stopMaintenance := context.WithCancel(ctx)
	defer stopMaintenance()
	go st.RunMaintenance(maintenance, pruneInterval)

	ln, err := net.Listen("tcp", cfg.Server.Bind)
	if err != nil {
		return err
	}
	log.Info("listening", "address", ln.Addr().String())
	if ready != nil {
		ready <- ln.Addr().String()
	}
	srv := httpserver.NewServer(cfg.Server.Bind, handler, log.With("component", "http"))
	err = httpserver.Run(ctx, srv, ln, shutdownTimeout)
	log.Info("stopped", "error", errorString(err))
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
