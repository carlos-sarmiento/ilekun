package httpserver

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func tag(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Route", name)
		if _, err := io.ReadAll(r.Body); err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusTeapot)
	})
}

// proxy is the trusted proxy in these tests; do sends from it.
var proxy = netip.MustParseAddr("192.0.2.10")

func do(h http.Handler, method, target string, body io.Reader) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(method, target, body)
	r.RemoteAddr = "192.0.2.10:41000"
	h.ServeHTTP(rec, r)
	return rec
}

func opts() Options {
	return Options{MCP: tag("mcp"), GrantsValidate: tag("validate"), GrantsRevocations: tag("revocations"), UI: tag("ui"),
		TrustedProxies: []netip.Addr{proxy}, Origin: "https://ilekun.example"}
}

func TestRouting(t *testing.T) {
	h := Handler(opts())
	cases := []struct {
		method, path, route string
	}{
		{"POST", "/mcp", "mcp"},
		{"GET", "/mcp", "mcp"},
		{"DELETE", "/mcp", "mcp"},
		{"POST", "/mcp?x=1", "mcp"},
		{"POST", "/mcpx", "ui"},
		{"POST", "/mcp/", "ui"},
		{"POST", "/mcp/x", "ui"},
		{"POST", "/mcp/p/nightly-jobs", "mcp"},
		{"GET", "/mcp/p/nightly-jobs", "mcp"},
		{"DELETE", "/mcp/p/pr-checks", "mcp"},
		{"POST", "/mcp/p/", "mcp"}, // the engine refuses it with 404
		{"POST", "/mcp/p", "ui"},
		{"POST", "/mcp/px", "ui"},
		{"POST", "/mcp/q/x", "ui"},
		{"GET", "/MCP", "ui"},
		{"POST", "/grants/validate", "ui"}, // retired legacy callback path
		{"POST", "/grants/validatex", "ui"},
		{"POST", "/grants/validate/", "ui"},
		{"POST", "/grants", "ui"},
		{"POST", "/.well-known/nebartva/validate", "validate"},
		{"POST", "/.well-known/nebartva/validate?x=1", "validate"},
		{"POST", "/.well-known/nebartva/revocations", "revocations"},
		{"POST", "/.well-known/nebartva/validate/", "ui"},
		{"POST", "/.well-known/nebartva/validatex", "ui"},
		{"POST", "/.well-known/nebartva/revocations/", "ui"},
		{"POST", "/.well-known/nebartva/revocation", "ui"},
		{"POST", "/.well-known/nebartva/", "ui"},
		{"POST", "/.well-known/nebartva", "ui"},
		{"GET", "/.well-known/openid-configuration", "ui"},
		{"POST", "/.well-known/NEBARTVA/validate", "ui"},
		{"POST", "/x/.well-known/nebartva/validate", "ui"},
		{"GET", "/healthzx", "ui"},
		{"GET", "/", "ui"},
		{"GET", "/servers", "ui"},
		{"GET", "/api/assignments", "ui"},
	}
	for _, c := range cases {
		rec := do(h, c.method, c.path, nil)
		if got := rec.Header().Get("X-Route"); got != c.route {
			t.Errorf("%s %s: routed to %q, want %q", c.method, c.path, got, c.route)
		}
	}
}

func TestHealthz(t *testing.T) {
	h := Handler(Options{MCP: tag("mcp"), UI: tag("ui")})
	rec := do(h, "GET", "/healthz", nil)
	if rec.Code != 200 || rec.Body.String() != `{"status":"ok"}` || rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("X-Route") != "" {
		t.Fatalf("healthz: %d %q", rec.Code, rec.Body)
	}
	if rec := do(h, "HEAD", "/healthz", nil); rec.Code != 200 {
		t.Fatalf("head: %d", rec.Code)
	}
	if rec := do(h, "POST", "/healthz", nil); rec.Code != 405 {
		t.Fatalf("post healthz: %d", rec.Code)
	}
}

func TestValidateWithoutNebartva(t *testing.T) {
	h := Handler(Options{MCP: tag("mcp"), UI: tag("ui")})
	for _, path := range []string{ValidatePath, RevocationsPath} {
		if rec := do(h, "POST", path, strings.NewReader("{}")); rec.Code != 503 || !strings.Contains(rec.Body.String(), "nebartva_not_configured") {
			t.Fatalf("%s nil: %d %s", path, rec.Code, rec.Body)
		}
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			if rec := do(h, method, path, nil); rec.Code != 405 || rec.Header().Get("Allow") != "POST" || rec.Header().Get("X-Route") != "" {
				t.Fatalf("%s %s: %d", method, path, rec.Code)
			}
		}
	}
}

func TestBodyLimits(t *testing.T) {
	h := Handler(opts())
	big := strings.Repeat("x", MaxUIBody+1)
	if rec := do(h, "POST", "/servers", strings.NewReader(big)); rec.Code != 413 {
		t.Fatalf("ui limit: %d", rec.Code)
	}
	if rec := do(h, "POST", ValidatePath, strings.NewReader(big)); rec.Code != 413 {
		t.Fatalf("%s limit: %d", ValidatePath, rec.Code)
	}
	if rec := do(h, "POST", RevocationsPath, strings.NewReader(strings.Repeat("x", MaxRevocationsBody))); rec.Code != 418 {
		t.Fatalf("revocations at its limit: %d", rec.Code)
	}
	if rec := do(h, "POST", RevocationsPath, strings.NewReader(strings.Repeat("x", MaxRevocationsBody+1))); rec.Code != 413 {
		t.Fatalf("revocations limit: %d", rec.Code)
	}
	if rec := do(h, "POST", "/mcp", strings.NewReader(big)); rec.Code != 418 {
		t.Fatalf("mcp allows more than the UI limit: %d", rec.Code)
	}
	if rec := do(h, "POST", "/mcp", strings.NewReader(strings.Repeat("x", MaxMCPBody+1))); rec.Code != 413 {
		t.Fatalf("mcp limit: %d", rec.Code)
	}
}

func TestRunGracefulShutdown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	streamStarted := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			close(streamStarted)
			<-r.Context().Done() // ends when shutdown cancels the base context
			return
		}
		w.Write([]byte("ok"))
	})
	srv := NewServer(ln.Addr().String(), h, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, srv, ln, 5*time.Second) }()

	resp, err := http.Get("http://" + ln.Addr().String() + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	stream, err := http.Get("http://" + ln.Addr().String() + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	<-streamStarted
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("shutdown waited on the open stream")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("shutdown too slow")
	}
}

// A connection that never sends a request must not hold shutdown; the
// standard library would wait until it is 5 seconds old.
func TestRunClosesUnusedConnections(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var states []http.ConnState
	srv := NewServer(ln.Addr().String(), http.NotFoundHandler(), nil)
	srv.ConnState = func(_ net.Conn, s http.ConnState) { mu.Lock(); states = append(states, s); mu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, srv, ln, 10*time.Second) }()

	idle, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(states)
		mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connection never accepted")
		}
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown waited on a connection that never sent a request")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("shutdown too slow")
	}
	// net/http runs the StateClosed hook after it stops tracking the
	// connection, so it may land just after Shutdown returns.
	deadline = time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		got := append([]http.ConnState(nil), states...)
		mu.Unlock()
		if got[len(got)-1] == http.StateClosed {
			if got[0] != http.StateNew {
				t.Fatalf("states: %v", got)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("existing ConnState hook not kept: %v", got)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// mcpRequest builds a request to an MCP route from peer with the given Host
// and Origin header lines (name, value pairs, sent as written).
func mcpRequest(path, peer, host string, headers ...string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
	r.RemoteAddr, r.Host = peer, host
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header[headers[i]] = append(r.Header[headers[i]], headers[i+1])
	}
	return r
}

func TestMCPBoundaryIsThePeerNotTheHost(t *testing.T) {
	reached := 0
	o := opts()
	o.MCP = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++; w.WriteHeader(http.StatusTeapot) })
	h := Handler(o)
	cases := []struct {
		name, path, peer, host string
		headers                []string
		want                   int
		body                   string
	}{
		{"trusted peer, alias host", "/mcp", "192.0.2.10:41000", "ilekun-alias.example", nil, 418, ""},
		{"trusted peer, no host", "/mcp/p/binder", "192.0.2.10:41000", "", nil, 418, ""},
		{"trusted peer, ip host", "/mcp", "192.0.2.10:41000", "192.0.2.9:8690", nil, 418, ""},
		{"exact origin", "/mcp", "192.0.2.10:41000", "ilekun.example", []string{"Origin", "https://ilekun.example"}, 418, ""},
		{"mapped peer", "/mcp", "[::ffff:192.0.2.10]:41000", "x", nil, 418, ""},
		{"untrusted peer", "/mcp", "198.51.100.7:5000", "ilekun.example", nil, 403, "proxy_required"},
		{"untrusted peer naming the proxy", "/mcp/p/binder", "198.51.100.7:5000", "ilekun.example",
			[]string{"X-Forwarded-For", "192.0.2.10", "Forwarded", "for=192.0.2.10", "X-Real-Ip", "192.0.2.10"}, 403, "proxy_required"},
		{"loopback peer", "/mcp", "127.0.0.1:5000", "ilekun.example", nil, 403, "proxy_required"},
		{"untrusted peer, exact origin", "/mcp", "198.51.100.7:5000", "ilekun.example", []string{"Origin", "https://ilekun.example"}, 403, "proxy_required"},
		{"foreign origin", "/mcp", "192.0.2.10:41000", "ilekun.example", []string{"Origin", "https://evil.example"}, 403, "origin_not_allowed"},
		{"slash suffixed origin", "/mcp", "192.0.2.10:41000", "ilekun.example", []string{"Origin", "https://ilekun.example/"}, 403, "origin_not_allowed"},
		{"null origin", "/mcp/p/binder", "192.0.2.10:41000", "ilekun.example", []string{"Origin", "null"}, 403, "origin_not_allowed"},
		{"case-different origin", "/mcp", "192.0.2.10:41000", "ilekun.example", []string{"Origin", "https://ILEKUN.example"}, 403, "origin_not_allowed"},
		{"duplicate origin", "/mcp", "192.0.2.10:41000", "ilekun.example", []string{"Origin", "https://ilekun.example", "Origin", "https://ilekun.example"}, 403, "origin_not_allowed"},
		{"empty origin", "/mcp", "192.0.2.10:41000", "ilekun.example", []string{"Origin", ""}, 403, "origin_not_allowed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := reached
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, mcpRequest(c.path, c.peer, c.host, c.headers...))
			if rec.Code != c.want || !strings.Contains(rec.Body.String(), c.body) {
				t.Fatalf("status %d %q, want %d %q", rec.Code, rec.Body, c.want, c.body)
			}
			if c.want == 403 && reached != before {
				t.Fatal("a refused request reached the MCP engine (and so the authority)")
			}
		})
	}
}

func TestMCPOriginHeaderNamesAreCaseInsensitive(t *testing.T) {
	// A raw request whose Origin lines differ only in case: net/http folds
	// them into one key, so two values arrive and the request is refused,
	// while one lowercase line with the exact value is accepted.
	h := Handler(opts())
	for _, c := range []struct {
		raw  string
		want int
	}{
		{"origin: https://ilekun.example\r\n", 418},
		{"ORIGIN: https://ilekun.example\r\n", 418},
		{"Origin: https://ilekun.example\r\norigin: https://ilekun.example\r\n", 403},
		{"oRiGiN: https://evil.example\r\n", 403},
	} {
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader("POST /mcp HTTP/1.1\r\nHost: alias.example\r\nContent-Length: 2\r\n" + c.raw + "\r\n{}")))
		if err != nil {
			t.Fatal(err)
		}
		req.RemoteAddr = "192.0.2.10:41000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Fatalf("%q: status %d, want %d", c.raw, rec.Code, c.want)
		}
	}
}

func TestMCPWithoutTrustedProxiesAdmitsNobody(t *testing.T) {
	o := opts()
	o.TrustedProxies = nil
	if rec := do(Handler(o), "POST", "/mcp", nil); rec.Code != 403 || !strings.Contains(rec.Body.String(), "proxy_required") {
		t.Fatalf("status %d %q", rec.Code, rec.Body)
	}
}
