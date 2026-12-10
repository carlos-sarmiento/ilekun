package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
)

func healthFor(t *testing.T, e *Engine, alias string) core.ServerHealth {
	t.Helper()
	for _, h := range e.Health() {
		if h.Alias == alias {
			return h
		}
	}
	t.Fatalf("no health entry for %s in %+v", alias, e.Health())
	return core.ServerHealth{}
}

func stateOf(e *Engine, alias string) core.HealthState {
	for _, h := range e.Health() {
		if h.Alias == alias {
			return h.State
		}
	}
	return ""
}

// statusServer answers every request with status and counts them.
func statusServer(t *testing.T, status int) (*httptest.Server, *int) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		if r.Header.Get("Nebartva-Request") != "" {
			t.Errorf("health check sent an attestation")
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(hs.Close)
	return hs, &n
}

func closedURL(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return "http://" + addr + "/mcp"
}

func nebartvaServer(alias, url string) core.Server {
	return core.Server{Alias: alias, DisplayName: alias, Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: url,
		NebartvaService: "svc-" + alias, Generation: "auto", Isolation: "shared", Enabled: true, Revision: 1}
}

func TestDescribeErr(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&url.Error{Op: "Post", URL: "https://x.invalid/mcp", Err: &net.DNSError{Err: "no such host", Name: "x.invalid"}}, "can't resolve x.invalid: no such host"},
		{fmt.Errorf("probe: %w", context.DeadlineExceeded), "no answer within 45s"},
		{&upstream.HTTPError{Status: 502, Body: "bad gateway"}, "HTTP 502 from the server: bad gateway"},
		{errors.New(`Post "http://h/mcp": EOF`), "EOF"},
	} {
		if got := describeErr(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

func TestClassifyReach(t *testing.T) {
	for _, c := range []struct {
		status int
		want   core.HealthState
		detail string
	}{
		{401, core.HealthReachable, "requires an agent identity (HTTP 401)"},
		{403, core.HealthReachable, "HTTP 403"},
		{400, core.HealthReachable, "HTTP 400"},
		{405, core.HealthReachable, "HTTP 405"},
		{200, core.HealthReachable, "without an agent identity"},
		{302, core.HealthDown, "redirect to login.example"},
		{404, core.HealthDown, "no MCP endpoint"},
		{502, core.HealthDown, "HTTP 502"},
		{503, core.HealthDown, "HTTP 503"},
	} {
		r := classifyReach(c.status, "https://login.example/start")
		if r.state != c.want || !strings.Contains(r.detail, c.detail) || r.ok != (c.want == core.HealthReachable) {
			t.Errorf("%d: %+v, want %s containing %q", c.status, r, c.want, c.detail)
		}
		if r.ok == (r.err != "") {
			t.Errorf("%d: ok %v but err %q", c.status, r.ok, r.err)
		}
	}
}

// TestHealthReportsEveryServer checks one engine's view of servers of each
// kind and transport, after on-demand checks.
func TestHealthReportsEveryServer(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("web", "legacy", core.KindOpen)
	e.stdioFixture("local", "modern")
	nb, nbHits := statusServer(t, http.StatusUnauthorized)
	e.cat.SetServer(nebartvaServer("almanac", nb.URL))
	broken, _ := statusServer(t, http.StatusServiceUnavailable)
	e.cat.SetServer(nebartvaServer("broken", broken.URL))
	e.cat.SetServer(nebartvaServer("gone", closedURL(t)))
	ghostURL := closedURL(t)
	e.cat.SetServer(core.Server{Alias: "ghost", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: ghostURL,
		Generation: "auto", Isolation: "shared", Enabled: true, Revision: 1})
	e.cat.SetServer(core.Server{Alias: "off", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: closedURL(t),
		Generation: "auto", Isolation: "shared", Revision: 1})
	eng := e.engine()
	ctx := ctxT(t)

	// Before any check, nothing is "unknown": each server is checking or
	// disabled.
	eng.syncHealth()
	for _, h := range eng.Health() {
		want := core.HealthChecking
		if h.Alias == "off" {
			want = core.HealthDisabled
		}
		if h.State != want || h.Detail == "" {
			t.Errorf("%s before checks: %+v", h.Alias, h)
		}
	}

	want := map[string]core.HealthState{
		"web": core.HealthHealthy, "local": core.HealthHealthy, "almanac": core.HealthReachable,
		"broken": core.HealthDown, "gone": core.HealthDown, "ghost": core.HealthDown, "off": core.HealthDisabled,
	}
	for alias, state := range want {
		h, err := eng.CheckHealth(ctx, alias)
		if err != nil {
			t.Fatal(err)
		}
		if h.State != state || h.Detail == "" {
			t.Errorf("%s: %+v, want %s", alias, h, state)
		}
		if state != core.HealthDisabled && h.CheckedAt.IsZero() {
			t.Errorf("%s: no check time", alias)
		}
		if state == core.HealthDown && h.LastError == "" {
			t.Errorf("%s: down without an error", alias)
		}
	}
	for _, alias := range []string{"web", "local"} {
		h := healthFor(t, eng, alias)
		if !h.ToolsKnown || h.ToolCount == 0 || h.Generation == "" || !h.Connected {
			t.Errorf("%s: %+v", alias, h)
		}
	}
	if h := healthFor(t, eng, "almanac"); h.ToolsKnown || !strings.Contains(h.Detail, "401") {
		t.Errorf("almanac: %+v", h)
	}
	if *nbHits != 1 {
		t.Errorf("almanac got %d requests, want 1", *nbHits)
	}
	if h := healthFor(t, eng, "broken"); !strings.Contains(h.LastError, "503") {
		t.Errorf("broken: %+v", h)
	}
	if h := healthFor(t, eng, "ghost"); h.Detail != "Can't connect to "+strings.TrimSuffix(strings.TrimPrefix(ghostURL, "http://"), "/mcp")+": connection refused." {
		t.Errorf("ghost: %q", h.Detail)
	}
	if h := healthFor(t, eng, "gone"); !strings.HasPrefix(h.LastError, "can't connect to 127.0.0.1:") || !strings.HasSuffix(h.LastError, "connection refused") {
		t.Errorf("gone: %+v", h)
	}

	// Removing a server drops its entry.
	e.cat.RemoveServer("ghost")
	waitFor(t, "ghost dropped", func() bool {
		for _, h := range eng.Health() {
			if h.Alias == "ghost" {
				return false
			}
		}
		return true
	})
}

// TestNebartvaListingIsRemembered checks that a Nebartva-kind server's
// tools, listed for a principal, are kept with who and when, and survive a
// restart through the listing store.
func TestNebartvaListingIsRemembered(t *testing.T) {
	e := newEnv(t)
	store := &memListings{}
	e.listings = store
	e.restart()
	e.httpFixture("nb", "legacy", core.KindNebartva)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "nb")
	if _, ok := e.engine().ToolListing("nb"); ok {
		t.Fatal("listing before anyone listed")
	}
	cs := e.connect(tok, "2025-11-25", nil)
	if _, err := cs.ListTools(ctxT(t), nil); err != nil {
		t.Fatal(err)
	}
	l, ok := e.engine().ToolListing("nb")
	if !ok || l.PrincipalID != p.ID || len(l.Tools) == 0 || time.Since(l.At) > time.Minute {
		t.Fatalf("listing: %v %+v", ok, l)
	}
	var first struct{ Name string }
	_ = json.Unmarshal(l.Tools[0], &first)
	if strings.Contains(first.Name, "__") {
		t.Fatalf("listing keeps exposed names: %s", first.Name)
	}
	h := healthFor(t, e.engine(), "nb")
	if !h.ToolsKnown || h.ToolCount != len(l.Tools) || h.ListedFor != p.ID || h.State != core.HealthHealthy {
		t.Fatalf("health: %+v", h)
	}
	if len(store.get()) != 1 {
		t.Fatalf("listing not persisted: %+v", store.get())
	}
	e.restart()
	l2, ok := e.engine().ToolListing("nb")
	if !ok || l2.PrincipalID != p.ID || len(l2.Tools) != len(l.Tools) {
		t.Fatalf("listing after restart: %v %+v", ok, l2)
	}
}

// TestBackgroundChecks checks that the loop checks new servers by itself,
// and leaves a live connection alone.
func TestBackgroundChecks(t *testing.T) {
	e := newEnv(t)
	e.healthEvery = time.Hour
	e.restart()
	f := e.httpFixture("web", "modern", core.KindOpen)
	nb, nbHits := statusServer(t, http.StatusUnauthorized)
	e.cat.SetServer(nebartvaServer("almanac", nb.URL))
	eng := e.engine()
	waitFor(t, "first checks", func() bool {
		return stateOf(eng, "web") == core.HealthHealthy && stateOf(eng, "almanac") == core.HealthReachable
	})
	before := len(f.Requests())
	// Not due again for an hour: further ticks add no traffic.
	time.Sleep(2 * healthTick)
	if n := len(f.Requests()); n != before {
		t.Errorf("web got %d more requests while not due", n-before)
	}
	if *nbHits != 1 {
		t.Errorf("almanac got %d requests, want 1", *nbHits)
	}
	// A due check of a connected server sends nothing either.
	eng.mu.Lock()
	eng.health["web"].next = time.Now()
	eng.mu.Unlock()
	eng.startDueChecks()
	waitFor(t, "check done", func() bool {
		eng.mu.Lock()
		defer eng.mu.Unlock()
		r := eng.health["web"]
		return r.running == nil && r.next.After(time.Now())
	})
	if n := len(f.Requests()); n != before {
		t.Errorf("checking a connected server sent %d requests", n-before)
	}
}

// A background check selected before a previous check finished must not
// probe again after that check has scheduled its next run.
func TestQueuedBackgroundCheckRespectsNextRun(t *testing.T) {
	e := newEnv(t)
	hs, hits := statusServer(t, http.StatusUnauthorized)
	e.cat.SetServer(nebartvaServer("queued", hs.URL))
	eng := e.engine()
	if _, err := eng.CheckHealth(ctxT(t), "queued"); err != nil {
		t.Fatal(err)
	}
	eng.runCheck(ctxT(t), "queued", false)
	if *hits != 1 {
		t.Fatalf("queued background check sent another request: got %d, want 1", *hits)
	}
	if _, err := eng.CheckHealth(ctxT(t), "queued"); err != nil {
		t.Fatal(err)
	}
	if *hits != 2 {
		t.Fatalf("manual check did not probe immediately: got %d, want 2", *hits)
	}
}

// TestCheckCoalesces checks that concurrent checks of one server share one
// request.
func TestCheckCoalesces(t *testing.T) {
	e := newEnv(t)
	release := make(chan struct{})
	var mu sync.Mutex
	hits := 0
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		<-release
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(hs.Close)
	e.cat.SetServer(nebartvaServer("slow", hs.URL))
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if h, err := e.engine().CheckHealth(ctx, "slow"); err != nil || h.State != core.HealthReachable {
				t.Errorf("check: %v %+v", err, h)
			}
		}()
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()
	if hits != 1 {
		t.Fatalf("%d requests for 5 concurrent checks", hits)
	}
}

// TestStdioIdleIsHealthy checks that a stdio child stopped for idleness is
// reported healthy, not down.
func TestStdioIdleIsHealthy(t *testing.T) {
	e := newEnv(t)
	e.stdioFixture("local", "modern")
	eng := e.engine()
	if h, err := eng.CheckHealth(ctxT(t), "local"); err != nil || h.State != core.HealthHealthy {
		t.Fatalf("check: %v %+v", err, h)
	}
	eng.mu.Lock()
	c := eng.conns[connKey{"local", "", ""}]
	eng.mu.Unlock()
	c.client.Close() // stands in for the idle stop: not ready, no error
	h := healthFor(t, eng, "local")
	if h.State != core.HealthHealthy || h.Connected || !strings.Contains(h.Detail, "starts on the next call") {
		t.Fatalf("idle: %+v", h)
	}
}

// TestHealthAfterLiveCall checks that a connection used by a principal
// marks its server healthy without a separate check.
func TestHealthAfterLiveCall(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("web", "legacy", core.KindOpen)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "web")
	cs := e.connect(tok, "", nil)
	if _, err := cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: "web__echo", Arguments: map[string]any{"text": "x"}}); err != nil {
		t.Fatal(err)
	}
	e.engine().syncHealth()
	if h := healthFor(t, e.engine(), "web"); h.State != core.HealthHealthy || !h.Connected {
		t.Fatalf("health: %+v", h)
	}
}

type memListings struct {
	mu sync.Mutex
	m  map[string]core.ToolListing
}

func (s *memListings) PutListing(_ context.Context, l core.ToolListing) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]core.ToolListing{}
	}
	s.m[l.Alias] = l
	return nil
}

func (s *memListings) Listings(context.Context) ([]core.ToolListing, error) {
	return s.get(), nil
}

func (s *memListings) get() []core.ToolListing {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.ToolListing
	for _, l := range s.m {
		out = append(out, l)
	}
	return out
}
