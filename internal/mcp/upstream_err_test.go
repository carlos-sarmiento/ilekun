package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fixture"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// A refusal for want of a Nebartva grant reaches the agent as the server's original error, as the
// message and, with its grant_request, as data.
func TestUpstreamErrReportsGrantRefusal(t *testing.T) {
	body := `{"error":{"code":"nebartva_grant_required","grant_request":{"payload":{"resource":"notify","topic":"alerts"},"scope":"session","service":"notify","standing":false,"ttl_seconds":86400,"type":"notify.topic.publish"},"message":"a Nebartva grant for notify.topic.publish is required (reason: no_matching_grant)","reason":"no_matching_grant"}}`
	got := upstreamErr("srv", fmt.Errorf("call: %w", &upstream.HTTPError{Status: 403, Body: body, Refusal: body}))
	if got.Message != body {
		t.Fatalf("message = %q, want the original error %q", got.Message, body)
	}
	var data struct {
		Error struct {
			Code         string         `json:"code"`
			GrantRequest map[string]any `json:"grant_request"`
		} `json:"error"`
	}
	if err := json.Unmarshal(got.Data, &data); err != nil {
		t.Fatalf("data is not the upstream body: %v (%s)", err, got.Data)
	}
	if data.Error.Code != "nebartva_grant_required" || data.Error.GrantRequest["type"] != "notify.topic.publish" {
		t.Fatalf("data lost the grant request: %s", got.Data)
	}
}

// shopCatalogDenial is a 403 body in the shape a Nebartva resource service sends for a
// call without the capability it needs: a code in error, the explanation in message, and
// the grant to request.
const shopCatalogDenial = `{"error":"grant_required","message":"Access denied, not an outage: this call needs the Nebartva capability shop.catalog on service shop, and this agent has no such grant. It allows: Search the shop catalog and read item details and reviews through the catalog MCP until revoked. Does not grant access to orders, checkout, or account administration. To get it, call Nebartva's request_grant with the fields of \"grant\" in this response copied unchanged (a standing (no expiry) agent grant) plus a short purpose saying why you need it, ask a person to approve the request, then retry this call.","service":"shop","type":"shop.catalog","payload":{"resource":"shop","operation":"catalog"},"reason":"no_matching_grant","grant":{"service":"shop","type":"shop.catalog","payload":{"resource":"shop","operation":"catalog"},"scope":"agent","standing":true}}`

var shopCatalogGrant = map[string]any{
	"service": "shop", "type": "shop.catalog",
	"payload": map[string]any{"resource": "shop", "operation": "catalog"},
	"scope":   "agent", "standing": true,
}

// A realistic catalog denial, longer than the preview, reaches the agent whole as the
// message, with every grant field it needs left intact in the data too.
func TestUpstreamErrForwardsOriginalRefusal(t *testing.T) {
	grant := shopCatalogGrant
	got := upstreamErr("srv", &upstream.HTTPError{Status: 403, Body: shopCatalogDenial[:512], Refusal: shopCatalogDenial})
	if got.Message != shopCatalogDenial {
		t.Fatalf("message = %q, want the original error %q", got.Message, shopCatalogDenial)
	}
	var data struct {
		Grant map[string]any `json:"grant"`
	}
	if err := json.Unmarshal(got.Data, &data); err != nil {
		t.Fatalf("data is not the upstream body: %v (%s)", err, got.Data)
	}
	// Everything request_grant needs besides the caller's own purpose.
	for _, key := range []string{"service", "type", "payload", "scope", "standing"} {
		if _, ok := data.Grant[key]; !ok {
			t.Fatalf("data grant lacks %s: %s", key, got.Data)
		}
	}
	if fmt.Sprint(data.Grant) != fmt.Sprint(grant) {
		t.Fatalf("data grant changed: %v, want %v", data.Grant, grant)
	}
}

// A Nebartva resource service's refusal keeps every field the agent needs to request the grant
// in the message, which is all many clients show: here the Afterglow gate's grant_required body,
// sent indented, arrives on one line and otherwise unchanged, as the message and the data.
func TestUpstreamErrKeepsEveryRefusalField(t *testing.T) {
	indented := "{\n  \"error\": {\n    \"code\": \"grant_required\",\n    \"message\": \"a standing Nebartva grant is required\",\n" +
		"    \"service\": \"afterglow\",\n    \"type\": \"afterglow.access\",\n    \"payload\": {\"resource\": \"afterglow\"},\n" +
		"    \"scope\": \"agent\",\n    \"standing\": true,\n    \"reason\": \"no_matching_grant\"\n  }\n}"
	got := upstreamErr("srv", &upstream.HTTPError{Status: 403, Body: indented, Refusal: indented})
	want := `{"error":{"code":"grant_required","message":"a standing Nebartva grant is required","service":"afterglow","type":"afterglow.access","payload":{"resource":"afterglow"},"scope":"agent","standing":true,"reason":"no_matching_grant"}}`
	if got.Message != want {
		t.Fatalf("message = %q, want %q", got.Message, want)
	}
	if string(got.Data) != want {
		t.Fatalf("data = %s, want the body %s", got.Data, want)
	}
}

// A refusal that is not JSON reaches the agent as the text the server sent, with no data.
func TestUpstreamErrRefusalWithoutJSON(t *testing.T) {
	got := upstreamErr("srv", &upstream.HTTPError{Status: 401, Body: "unauthorized"})
	if got.Message != "unauthorized" || got.Data != nil {
		t.Fatalf("got %q with data %s", got.Message, got.Data)
	}
}

// Only an error that is not a JSON object up to the refusal bound is kept as a preview, and the
// message says it was cut rather than passing a prefix off as the whole error.
func TestUpstreamErrMarksCutPreview(t *testing.T) {
	preview := strings.Repeat("x", upstream.ErrorPreviewBytes)
	got := upstreamErr("srv", &upstream.HTTPError{Status: 403, Body: preview})
	want := preview + " [cut: only the first 512 bytes of this upstream error were kept]"
	if got.Message != want || got.Data != nil {
		t.Fatalf("got %q with data %s", got.Message, got.Data)
	}
}

// An empty refusal has no words to pass on, so the message names the status.
func TestUpstreamErrEmptyRefusal(t *testing.T) {
	got := upstreamErr("srv", &upstream.HTTPError{Status: 403})
	if got.Message != "upstream refused the request (HTTP 403)" || got.Data != nil {
		t.Fatalf("got %q with data %s", got.Message, got.Data)
	}
}

func TestUpstreamErrFailuresStayUnavailable(t *testing.T) {
	if got := upstreamErr("srv", &upstream.HTTPError{Status: 502, Body: "bad gateway"}); !strings.HasPrefix(got.Message, "upstream unavailable:") {
		t.Fatalf("5xx message = %q", got.Message)
	}
	if got := upstreamErr("srv", context.DeadlineExceeded); got.Message != "upstream timed out" {
		t.Fatalf("timeout message = %q", got.Message)
	}
}

// answeringUpstream registers alias as an HTTP upstream that answers every tools/call with status
// and body (as JSON) and everything else as the echo fixture, and connects a client assigned to it.
func answeringUpstream(t *testing.T, alias string, status int, body string) (*env, *sdk.ClientSession) {
	t.Helper()
	e := newEnv(t)
	f := fixture.New(fixture.Options{Era: "modern", Name: alias})
	t.Cleanup(f.Close)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if bytes.Contains(raw, []byte(`"tools/call"`)) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		f.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		hs.CloseClientConnections()
		hs.Close()
	})
	e.cat.SetServer(core.Server{Description: "Refusing.", Alias: alias, DisplayName: alias, Kind: core.KindOpen,
		Transport: core.TransportHTTP, URL: hs.URL, Generation: "auto", Isolation: "shared", Enabled: true, Revision: 1})
	tok, p := e.principal("agent-b")
	e.cat.Assign(p.ID, alias)
	return e, e.connect(tok, "", nil)
}

func callWireError(t *testing.T, cs *sdk.ClientSession, tool string) *jsonrpc.Error {
	t.Helper()
	res, err := cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: tool, Arguments: map[string]any{"text": "door"}})
	var we *jsonrpc.Error
	if !errors.As(err, &we) {
		t.Fatalf("call returned %+v, %v; want a JSON-RPC error", res, err)
	}
	return we
}

// A realistic catalog denial, served by a local HTTP upstream, reaches an MCP client through
// the real transport as the original error, with the grant to request intact, while the server's
// last error, shown to operators in health, stays a short preview.
func TestCatalogDenialReachesClientIntact(t *testing.T) {
	if len(shopCatalogDenial) <= 512 {
		t.Fatalf("fixture is %d bytes; it must exceed the 512-byte preview", len(shopCatalogDenial))
	}
	e, cs := answeringUpstream(t, "cat", http.StatusForbidden, shopCatalogDenial)
	we := callWireError(t, cs, "cat__echo")
	if we.Message != shopCatalogDenial {
		t.Fatalf("message = %q\nwant the original error %q", we.Message, shopCatalogDenial)
	}
	var data struct {
		Grant map[string]any `json:"grant"`
	}
	if err := json.Unmarshal(we.Data, &data); err != nil {
		t.Fatalf("data is not the upstream body: %v (%s)", err, we.Data)
	}
	// Everything request_grant needs besides the caller's own purpose, exactly as the upstream sent it.
	if fmt.Sprint(data.Grant) != fmt.Sprint(shopCatalogGrant) {
		t.Fatalf("grant = %v, want %v", data.Grant, shopCatalogGrant)
	}
	last := healthFor(t, e.engine(), "cat").LastError
	if !strings.Contains(last, "HTTP 403") || len(last) > 600 || strings.Contains(last, `"standing"`) {
		t.Fatalf("last error is not a short preview (%d bytes): %q", len(last), last)
	}
}

// A long JSON body on a failure that is not a refusal keeps the 512-byte preview in the client's
// message and carries no data.
func TestLongJSONFailureKeepsPreview(t *testing.T) {
	long, _ := json.Marshal(map[string]any{"error": "boom", "trace": strings.Repeat("frame ", 400)})
	_, cs := answeringUpstream(t, "bad", http.StatusInternalServerError, string(long))
	we := callWireError(t, cs, "bad__echo")
	if !strings.HasPrefix(we.Message, "upstream unavailable:") || len(we.Message) > 700 || strings.Contains(we.Message, string(long[500:])) {
		t.Fatalf("500 message is not a short preview (%d bytes): %q", len(we.Message), we.Message)
	}
	if len(we.Data) != 0 {
		t.Fatalf("500 carried data: %s", we.Data)
	}
}
