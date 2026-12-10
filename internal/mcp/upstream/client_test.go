package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fixture"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

var stdioBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "ilekun-upstream-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	stdioBin = filepath.Join(dir, "fixture-stdio")
	if out, err := exec.Command("go", "build", "-o", stdioBin, "../internal/fixture/cmd/fixture-stdio").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building fixture: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func httpFixture(t *testing.T, era string) (*fixture.Server, string) {
	t.Helper()
	f := fixture.New(fixture.Options{Era: era})
	hs := httptest.NewServer(f.Handler())
	t.Cleanup(func() {
		hs.CloseClientConnections()
		hs.Close()
	})
	t.Cleanup(f.Close)
	return f, hs.URL
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestProbe(t *testing.T) {
	for _, tc := range []struct {
		transport, era, generation string
		want                       Era
		version                    string
	}{
		{"http", "legacy", "auto", EraLegacy, "2025-11-25"},
		{"http", "modern", "auto", EraModern, "2026-07-28"},
		{"http", "legacy", "legacy", EraLegacy, "2025-11-25"},
		{"http", "modern", "2026-07-28", EraModern, "2026-07-28"},
		{"stdio", "legacy", "auto", EraLegacy, "2025-11-25"},
		{"stdio", "modern", "auto", EraModern, "2026-07-28"},
	} {
		t.Run(tc.transport+"/"+tc.era+"/"+tc.generation, func(t *testing.T) {
			cfg := Config{Name: "t", Transport: tc.transport, Generation: tc.generation}
			if tc.transport == "http" {
				_, cfg.URL = httpFixture(t, tc.era)
			} else {
				cfg.Command = []string{stdioBin, "-era", tc.era}
				cfg.Dir = t.TempDir()
			}
			c := New(cfg)
			t.Cleanup(c.Close)
			res, err := c.Call(ctxT(t), "tools/call", []byte(`{"name":"echo","arguments":{"text":"x"}}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(res), `"x"`) {
				t.Fatalf("result %s", res)
			}
			era, version, caps := c.Info()
			if era != tc.want || version != tc.version || !caps.Has("tools") {
				t.Fatalf("era %v version %q caps %s", era, version, caps.Raw())
			}
			if _, err := c.Call(ctxT(t), "nosuch/method", nil, nil); err == nil {
				t.Fatalf("unknown method succeeded")
			} else {
				var we *wire.Error
				if !errors.As(err, &we) {
					t.Fatalf("expected a JSON-RPC error, got %v", err)
				}
			}
		})
	}
}

// TestProbeDiscoverWithoutVersions covers a legacy server that answers
// server/discover with its own payload (no supportedVersions, no
// capabilities), as some older servers do: Ilekun must fall back to the
// legacy handshake and see the server's real capabilities.
func TestProbeDiscoverWithoutVersions(t *testing.T) {
	f := fixture.New(fixture.Options{Era: "legacy"})
	t.Cleanup(f.Close)
	inner := f.Handler()
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			var m struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			_ = json.Unmarshal(body, &m)
			if m.Method == "server/discover" {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"name":"own","version":"1","mcp_endpoint":"/mcp"}}`, m.ID)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		hs.CloseClientConnections()
		hs.Close()
	})
	c := New(Config{Name: "t", Transport: "http", URL: hs.URL, Generation: "auto"})
	t.Cleanup(c.Close)
	res, err := c.Call(ctxT(t), "tools/list", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res), `"echo"`) {
		t.Fatalf("tools/list after fallback: %s", res)
	}
	era, version, caps := c.Info()
	if era != EraLegacy || version != "2025-11-25" || !caps.Has("tools") {
		t.Fatalf("era %v version %q caps %s", era, version, caps.Raw())
	}
}

// TestBackgroundSigner checks that background streams wait for a signer
// and start once one is available.
func TestBackgroundSigner(t *testing.T) {
	f, url := httpFixture(t, "legacy")
	var allow atomic.Bool
	sign := func(ctx context.Context, req *http.Request, body []byte) error {
		if !allow.Load() {
			return ErrNoSigner
		}
		req.Header.Set("Nebartva-Request", "bg")
		return nil
	}
	c := New(Config{Name: "t", Transport: "http", URL: url, Sign: sign})
	t.Cleanup(c.Close)
	call := func(ctx context.Context, req *http.Request, body []byte) error {
		req.Header.Set("Nebartva-Request", "call")
		return nil
	}
	if _, err := c.Call(ctxT(t), "tools/list", nil, &CallOptions{Sign: call}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if f.StreamCount() != 0 {
		t.Fatalf("GET stream opened without a signer")
	}
	allow.Store(true)
	if _, err := c.Call(ctxT(t), "tools/list", nil, &CallOptions{Sign: call}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.StreamCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if f.StreamCount() == 0 {
		t.Fatalf("GET stream not opened once a signer was available")
	}
	for _, r := range f.Requests() {
		v := r.Header.Get("Nebartva-Request")
		if (r.HTTPMethod == "GET" && v != "bg") || (r.HTTPMethod == "POST" && v != "call") {
			t.Fatalf("%s %s signed with %q", r.HTTPMethod, r.Method, v)
		}
	}
}

// TestStdioIdleAndRestart checks the idle stop and the crash restart.
func TestStdioIdleAndRestart(t *testing.T) {
	c := New(Config{
		Name: "t", Transport: "stdio", Command: []string{stdioBin, "-era", "legacy"},
		Dir: filepath.Join(t.TempDir(), "work"), IdleTimeout: 300 * time.Millisecond,
	})
	t.Cleanup(c.Close)
	if _, err := c.Call(ctxT(t), "tools/list", nil, nil); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for c.stdio.alive() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if c.stdio.alive() || c.Status().Connected {
		t.Fatalf("idle child still running")
	}
	if c.Status().LastError != "" {
		t.Fatalf("idle stop counted as a failure: %s", c.Status().LastError)
	}
	if _, err := c.Call(ctxT(t), "tools/list", nil, nil); err != nil {
		t.Fatalf("call after idle stop: %v", err)
	}
	if _, err := c.Call(ctxT(t), "tools/call", []byte(`{"name":"crash","arguments":{}}`), nil); err == nil {
		t.Fatalf("crash call succeeded")
	}
	start := time.Now()
	if _, err := c.Call(ctxT(t), "tools/list", nil, nil); err != nil {
		t.Fatalf("call after crash: %v", err)
	}
	if time.Since(start) < 500*time.Millisecond {
		t.Fatalf("restart did not wait for the backoff")
	}
	if c.Status().LastError == "" {
		t.Fatalf("crash not recorded")
	}
}

func TestStderrTail(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "noisy.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nyes stderr-line | head -c 200000 >&2\necho \"$GREETING\" >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	c := New(Config{Name: "t", Transport: "stdio", Command: []string{script}, Env: []string{"PATH=" + os.Getenv("PATH"), "GREETING=from-env"}, ProbeTimeout: time.Second, StderrLimit: 1024})
	t.Cleanup(c.Close)
	_, _ = c.Call(ctxT(t), "tools/list", nil, nil)
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(c.Status().StderrTail, "from-env") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	tail := c.Status().StderrTail
	if len(tail) > 1024 || !strings.HasSuffix(strings.TrimSpace(tail), "from-env") {
		t.Fatalf("stderr tail (%d bytes) %q", len(tail), tail[max(0, len(tail)-60):])
	}
}
