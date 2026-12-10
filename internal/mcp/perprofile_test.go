package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fixture"
)

// TestPerProfileConnections is the engine-level check of per_profile
// isolation. One upstream origin serves the plain MCP
// endpoint and the per-profile one from two separate fixtures, so a change
// made on one endpoint can only have reached the connection that dials it.
// It checks that the profile's session reaches "<url>/p/<profile>" and the
// main session "<url>", that the two are separate connections, that the
// attestation is minted for the profile's request target, and that a list
// change on one connection notifies only the catalog that connection serves.
func TestPerProfileConnections(t *testing.T) {
	e := newEnv(t)

	var mu sync.Mutex
	var paths []string
	plain := fixture.New(fixture.Options{Era: "modern", Name: "skills"})
	profile := fixture.New(fixture.Options{Era: "modern", Name: "skills"})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/mcp":
			plain.Handler().ServeHTTP(w, r)
		case "/mcp/p/pr-checks":
			profile.Handler().ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(up.Close)
	t.Cleanup(plain.Close)
	t.Cleanup(profile.Close)

	e.cat.SetServer(core.Server{Description: "Skills.", Alias: "skills", DisplayName: "skills",
		Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: up.URL + "/mcp",
		NebartvaService: "skills", Generation: "auto", Isolation: "per_profile", Enabled: true, Revision: 1})

	tok, p := e.principal("auden")
	key := core.CatalogKey(p.ID, "pr-checks")
	e.cat.AddProfile(p.ID, "pr-checks")
	e.cat.Assign(p.ID, "skills")
	e.cat.Assign(key, "skills")

	mainCh, profileCh := make(chan struct{}, 32), make(chan struct{}, 32)
	notify := func(ch chan struct{}) func(context.Context, *sdk.ToolListChangedRequest) {
		return func(context.Context, *sdk.ToolListChangedRequest) { ch <- struct{}{} }
	}
	mcs := e.connectAt("/mcp", tok, "", &sdk.ClientOptions{ToolListChangedHandler: notify(mainCh)})
	pcs := e.connectAt("/mcp/p/pr-checks", tok, "", &sdk.ClientOptions{ToolListChangedHandler: notify(profileCh)})
	if _, err := mcs.ListTools(ctxT(t), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := pcs.ListTools(ctxT(t), nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both upstream streams", func() bool {
		return plain.ListenCount()+plain.StreamCount() > 0 && profile.ListenCount()+profile.StreamCount() > 0
	})

	// The profile's session reached "<url>/p/<profile>" and the main
	// session "<url>"; nothing else was dialed.
	mu.Lock()
	seen := slices.Compact(slices.Clone(paths))
	mu.Unlock()
	if !slices.Contains(seen, "/mcp") || !slices.Contains(seen, "/mcp/p/pr-checks") {
		t.Fatalf("upstream paths = %v, want both /mcp and /mcp/p/pr-checks", seen)
	}
	for _, path := range seen {
		if path != "/mcp" && path != "/mcp/p/pr-checks" {
			t.Errorf("upstream saw an unexpected path %q", path)
		}
	}

	// The two sessions are two connections, keyed by the profile as well
	// as the principal.
	eng := e.engine()
	eng.mu.Lock()
	var keys []connKey
	for k := range eng.conns {
		if k.alias == "skills" {
			keys = append(keys, k)
		}
	}
	eng.mu.Unlock()
	want := []connKey{{"skills", p.ID, ""}, {"skills", p.ID, "pr-checks"}}
	if len(keys) != len(want) {
		t.Fatalf("connections for skills = %+v, want %+v", keys, want)
	}
	for _, w := range want {
		if !slices.Contains(keys, w) {
			t.Errorf("no connection %+v (have %+v)", w, keys)
		}
	}

	// The profile's attestation is minted for the profile's request target,
	// which is what stops the agent claiming another profile.
	var attestedMain, attestedProfile bool
	for _, c := range e.att.Calls() {
		switch c.URL {
		case up.URL + "/mcp":
			attestedMain = true
		case up.URL + "/mcp/p/pr-checks":
			attestedProfile = true
		}
	}
	if !attestedMain || !attestedProfile {
		t.Errorf("attestation targets: main=%v profile=%v, want both (calls %+v)", attestedMain, attestedProfile, e.att.Calls())
	}

	drainCh := func(ch chan struct{}) {
		for {
			select {
			case <-ch:
			default:
				return
			}
		}
	}
	drain := func() { drainCh(mainCh); drainCh(profileCh) }
	silent := func(what string, ch chan struct{}) {
		t.Helper()
		select {
		case <-ch:
			t.Fatalf("%s: got a tools/list_changed on a catalog that should not have been notified", what)
		case <-time.After(300 * time.Millisecond):
		}
	}

	// A change on the profile's connection notifies the profile's catalog
	// and not the principal's main one.
	drain()
	profile.AddTool("profile-extra")
	select {
	case <-profileCh:
	case <-time.After(10 * time.Second):
		t.Fatal("the profile's catalog got no tools/list_changed from its own connection")
	}
	silent("profile-side change", mainCh)

	// A change on the main connection does the reverse.
	drain()
	plain.AddTool("main-extra")
	select {
	case <-mainCh:
	case <-time.After(10 * time.Second):
		t.Fatal("the main catalog got no tools/list_changed from its own connection")
	}
	silent("main-side change", profileCh)

	if names := toolNames(t, pcs); !slices.Contains(names, "skills__profile-extra") || slices.Contains(names, "skills__main-extra") {
		t.Errorf("profile tools = %v, want its own extra only", names)
	}
	if names := toolNames(t, mcs); !slices.Contains(names, "skills__main-extra") || slices.Contains(names, "skills__profile-extra") {
		t.Errorf("main tools = %v, want its own extra only", names)
	}
}
