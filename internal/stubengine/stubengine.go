// Package stubengine is a placeholder MCP engine used until internal/mcp is
// wired into cmd/ilekun. Its handler answers every request with HTTP 503 and
// a JSON-RPC error, so the rest of Ilekun builds, runs and can be tested.
package stubengine

import (
	"context"
	"errors"
	"net/http"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// ErrNotBuilt is returned by CheckHealth.
var ErrNotBuilt = errors.New("the MCP engine is not built into this binary")

// Engine implements core.Engine without serving MCP.
type Engine struct{}

var _ core.Engine = Engine{}

// New matches the internal/mcp constructor's signature.
func New(core.EngineOptions) (core.Engine, error) { return Engine{}, nil }

var body = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"the MCP engine is not built into this binary"}}`)

// Handler answers 503 with a JSON-RPC internal error.
func (Engine) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write(body)
	})
}

// Health reports nothing.
func (Engine) Health() []core.ServerHealth { return nil }

// CheckHealth always fails with ErrNotBuilt.
func (Engine) CheckHealth(context.Context, string) (core.ServerHealth, error) {
	return core.ServerHealth{}, ErrNotBuilt
}

// ToolListing knows no listings.
func (Engine) ToolListing(string) (core.ToolListing, bool) { return core.ToolListing{}, false }

// Close does nothing.
func (Engine) Close() error { return nil }
