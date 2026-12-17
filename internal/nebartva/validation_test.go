package nebartva

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

func testCatalog() *fakeCatalog {
	return &fakeCatalog{servers: map[string]core.Server{
		"files": {Alias: "files", DisplayName: "Team files", Kind: core.KindGranted, Enabled: true, ToolGrants: core.ToolGrants{
			Grants: []core.NamedGrant{{Name: "purge", Description: "Deletes files for good."}},
			Tools:  map[string]string{"purge_all": "purge", "shred": "purge"},
		}},
		"inventory": {Alias: "inventory", DisplayName: "Doc Store", Kind: core.KindNebartva, Enabled: true},
		"open":      {Alias: "open", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://open.example/mcp", Enabled: true},
		"local":     {Alias: "local", Kind: core.KindOpen, Transport: core.TransportStdio, Enabled: true},
	}, identities: map[string]store.Identity{
		// A known agent; one only assignments name; one nothing names.
		"agent-b": {Kind: store.IdentityAgent, Principal: "agent-b", Exists: true},
		"vega":    {Kind: store.IdentityAgent, Principal: "vega", Footprint: true},
		"nova":    {Kind: store.IdentityAgent, Principal: "nova"},
		// An existing token principal and a free name.
		"ilekun.laptop": {Kind: store.IdentityToken, Principal: "ilekun.laptop", Name: "laptop", Exists: true},
		"ilekun.desk":   {Kind: store.IdentityToken, Principal: "ilekun.desk", Name: "desk"},
		// A defined profile, a free one, and one whose owner is missing.
		"vega@notes":     {Kind: store.IdentityProfile, Principal: "vega", Profile: "notes", Exists: true, OwnerExists: true},
		"vega@new":       {Kind: store.IdentityProfile, Principal: "vega", Profile: "new", OwnerExists: true},
		"ilekun.desk@ci": {Kind: store.IdentityProfile, Principal: "ilekun.desk", Name: "desk", Profile: "ci"},
	}}
}

type callbackResult struct {
	status   int
	response validationResponse
	raw      string
}

func callValidation(t *testing.T, handler http.Handler, token string, body string) callbackResult {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/.well-known/nebartva/validate", strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	result := callbackResult{status: w.Code, raw: w.Body.String()}
	if w.Code == http.StatusOK {
		if w.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("content type %q", w.Header().Get("Content-Type"))
		}
		decodeInto(t, w.Body.Bytes(), &result.response)
	}
	return result
}

func validationBody(agentID, capabilityType, payload, requested string) string {
	return `{"agent_id":"` + agentID + `","session_fingerprint":"fp","type":"` + capabilityType + `","payload":` + payload + `,"requested":` + requested + `}`
}

const (
	sessionHour = `{"scope":"session","standing":false,"ttl_seconds":3600}`
	agentHour   = `{"scope":"agent","standing":false,"ttl_seconds":3600}`
	standing    = `{"scope":"agent","standing":true}`
)

// checkAcceptable applies the checks Nebartva's serviceclient makes on a
// valid answer.
func checkAcceptable(t *testing.T, response validationResponse, requested string) {
	t.Helper()
	if !response.Valid || response.RejectionCode != "" || response.MaxTTLSeconds != 0 || response.CanonicalType == "" || response.Display == nil {
		t.Fatalf("response=%+v", response)
	}
	if len(response.Display.Title) == 0 || len(response.Display.Title) > 160 || len(response.Display.Summary) == 0 || len(response.Display.Summary) > 1000 {
		t.Fatalf("display=%+v", response.Display)
	}
	var want option
	_ = json.Unmarshal([]byte(requested), &want)
	if response.RequestedOption == nil || optionKey(*response.RequestedOption) != optionKey(want) {
		t.Fatalf("requested option %+v, want %+v", response.RequestedOption, want)
	}
	seen := map[string]bool{optionKey(want): true}
	if len(response.ApprovalOptions) > 8 {
		t.Fatalf("%d options", len(response.ApprovalOptions))
	}
	for _, o := range response.ApprovalOptions {
		if !validOption(o) || o.Label == "" || len(o.Label) > 80 || seen[optionKey(o)] {
			t.Fatalf("option %+v invalid or repeated", o)
		}
		seen[optionKey(o)] = true
	}
}

func scopes(options []option) map[string]bool {
	found := map[string]bool{}
	for _, o := range options {
		found[o.Scope] = true
	}
	return found
}

func TestValidationAuthentication(t *testing.T) {
	client := newTestClient(t, callbackAuthority)
	handler := client.ValidationHandler(testCatalog())
	body := validationBody("agent-b", "ilekun.server", `{"server":"files","access":"read"}`, sessionHour)
	if got := callValidation(t, handler, "", body); got.status != http.StatusUnauthorized {
		t.Fatalf("no token: %d", got.status)
	}
	if got := callValidation(t, handler, testServiceToken, body); got.status != http.StatusUnauthorized {
		t.Fatalf("service token accepted as callback token: %d", got.status)
	}
	r := httptest.NewRequest(http.MethodPost, "/.well-known/nebartva/validate", strings.NewReader(body))
	r.Header.Add("Authorization", "Bearer "+testCallbackToken)
	r.Header.Add("Authorization", "Bearer "+testCallbackToken)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("two Authorization headers: %d", w.Code)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/nebartva/validate", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", w.Code)
	}
	unconfigured := newTestClient(t, "")
	if got := callValidation(t, unconfigured.ValidationHandler(testCatalog()), testCallbackToken, body); got.status != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured: %d", got.status)
	}
	if got := callValidation(t, handler, testCallbackToken, body); got.status != http.StatusOK {
		t.Fatalf("valid token: %d %s", got.status, got.raw)
	}
}

func TestValidationRejectsMalformedRequests(t *testing.T) {
	handler := newTestClient(t, callbackAuthority).ValidationHandler(testCatalog())
	for name, body := range map[string]string{
		"unknown field": `{"agent_id":"agent-b","session_fingerprint":"fp","type":"ilekun.server","payload":{"server":"files","access":"read"},"requested":` + sessionHour + `,"extra":1}`,
		"trailing":      validationBody("agent-b", "ilekun.server", `{"server":"files","access":"read"}`, sessionHour) + `{}`,
		"not json":      `nope`,
		"too large":     validationBody("agent-b", "ilekun.server", `{"server":"`+strings.Repeat("a", maximumValidationBytes)+`","access":"read"}`, sessionHour),
		"option field":  validationBody("agent-b", "ilekun.server", `{"server":"files","access":"read"}`, `{"scope":"agent","standing":true,"extra":1}`),
	} {
		// The package answers a body that is not a strict validation request
		// with request_invalid before the policy runs, and 413 above 64 KiB.
		got := callValidation(t, handler, testCallbackToken, body)
		if name == "too large" {
			if got.status != http.StatusRequestEntityTooLarge {
				t.Errorf("%s: %d %s", name, got.status, got.raw)
			}
			continue
		}
		if got.status != http.StatusOK || got.response.Valid || got.response.RejectionCode != "request_invalid" {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
	}
	for name, test := range map[string]struct{ body, code string }{
		"bad agent id":       {validationBody("Agent-B!", "ilekun.server", `{"server":"files","access":"read"}`, sessionHour), "request_invalid"},
		"session standing":   {validationBody("agent-b", "ilekun.server", `{"server":"files","access":"read"}`, `{"scope":"session","standing":true}`), "request_invalid"},
		"no duration":        {validationBody("agent-b", "ilekun.server", `{"server":"files","access":"read"}`, `{"scope":"session","standing":false}`), "request_invalid"},
		"unknown scope":      {validationBody("agent-b", "ilekun.server", `{"server":"files","access":"read"}`, `{"scope":"world","standing":false,"ttl_seconds":1}`), "request_invalid"},
		"unknown type":       {validationBody("agent-b", "ilekun.admin", `{"server":"files","access":"read"}`, sessionHour), "capability_invalid"},
		"unknown server":     {validationBody("agent-b", "ilekun.server", `{"server":"missing","access":"read"}`, sessionHour), "capability_invalid"},
		"nebartva-kind":      {validationBody("agent-b", "ilekun.server", `{"server":"inventory","access":"read"}`, sessionHour), "capability_invalid"},
		"open server":        {validationBody("agent-b", "ilekun.server", `{"server":"open","access":"read"}`, sessionHour), "capability_invalid"},
		"built-in server":    {validationBody("agent-b", "ilekun.server", `{"server":"ilekun","access":"read"}`, sessionHour), "capability_invalid"},
		"bad access":         {validationBody("agent-b", "ilekun.server", `{"server":"files","access":"admin"}`, sessionHour), "capability_invalid"},
		"extra payload key":  {validationBody("agent-b", "ilekun.server", `{"server":"files","access":"read","tool":"x"}`, sessionHour), "capability_invalid"},
		"missing access":     {validationBody("agent-b", "ilekun.server", `{"server":"files"}`, sessionHour), "capability_invalid"},
		"payload not object": {validationBody("agent-b", "ilekun.server", `"files"`, sessionHour), "capability_invalid"},
		"alias with space":   {validationBody("agent-b", "ilekun.server", `{"server":"fi les","access":"read"}`, sessionHour), "capability_invalid"},
		"issuer session":     {validationBody("ilekun.dev-laptop", "ilekun.server", `{"server":"files","access":"read"}`, sessionHour), "scope_unsupported"},
	} {
		got := callValidation(t, handler, testCallbackToken, test.body)
		if got.status != http.StatusOK || got.response.Valid || got.response.RejectionCode != test.code || got.response.MaxTTLSeconds != 0 {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
	}
	got := callValidation(t, handler, testCallbackToken, validationBody("agent-b", "ilekun.server.manage", `{"servers":["files"]}`, `{"scope":"agent","standing":false,"ttl_seconds":86401}`))
	if got.response.Valid || got.response.RejectionCode != "ttl_out_of_range" || got.response.MaxTTLSeconds != 86400 {
		t.Fatalf("manage ttl: %s", got.raw)
	}
	// Rejections carry only the fields Nebartva allows with them.
	if strings.Contains(got.raw, "display") || strings.Contains(got.raw, "canonical") {
		t.Fatalf("rejection carries approval fields: %s", got.raw)
	}
}

func TestValidationCatalogFailure(t *testing.T) {
	handler := newTestClient(t, callbackAuthority).ValidationHandler(&fakeCatalog{err: errors.New("database closed")})
	for _, body := range []string{
		validationBody("agent-b", "ilekun.server", `{"server":"files","access":"read"}`, sessionHour),
		validationBody("agent-b", "ilekun.server.manage", `{"servers":["files"]}`, sessionHour),
		validationBody("agent-b", "ilekun.profile.create", `{"identities":["agent-b"]}`, sessionHour),
	} {
		if got := callValidation(t, handler, testCallbackToken, body); got.status != http.StatusServiceUnavailable || strings.Contains(got.raw, "database") {
			t.Fatalf("catalog failure: %d %s", got.status, got.raw)
		}
	}
}

func TestValidationServerCapability(t *testing.T) {
	handler := newTestClient(t, callbackAuthority).ValidationHandler(testCatalog())
	got := callValidation(t, handler, testCallbackToken, validationBody("agent-b", "ilekun.server", `{"access":"read","server":"files"}`, sessionHour))
	checkAcceptable(t, got.response, sessionHour)
	if got.response.CanonicalType != "ilekun.server" || string(got.response.CanonicalPayload) != `{"server":"files","access":"read"}` {
		t.Fatalf("canonical=%s %s", got.response.CanonicalType, got.response.CanonicalPayload)
	}
	if s := scopes(got.response.ApprovalOptions); !s["session"] || !s["agent"] {
		t.Fatalf("agent options=%+v", got.response.ApprovalOptions)
	}
	if !strings.Contains(got.response.Display.Title, "Team files") || !strings.Contains(got.response.Display.Summary, "agent-b") || !strings.Contains(got.response.Display.Summary, `"files"`) {
		t.Fatalf("display=%+v", got.response.Display)
	}
	var about target
	decodeInto(t, got.response.AdditionalData, &about)
	if about != (target{Alias: "files", DisplayName: "Team files", Kind: "granted", Enabled: true}) {
		t.Fatalf("additional data=%+v", about)
	}

	got = callValidation(t, handler, testCallbackToken, validationBody("agent-b", "ilekun.server", `{"server":"files","access":"write"}`, standing))
	checkAcceptable(t, got.response, standing)
	if !strings.Contains(got.response.Display.Title, "write") {
		t.Fatalf("write display=%+v", got.response.Display)
	}

	got = callValidation(t, handler, testCallbackToken, validationBody("ilekun.dev-laptop", "ilekun.server", `{"server":"files","access":"read"}`, agentHour))
	checkAcceptable(t, got.response, agentHour)
	if s := scopes(got.response.ApprovalOptions); s["session"] || !s["agent"] {
		t.Fatalf("issuer options=%+v", got.response.ApprovalOptions)
	}
}

func TestValidationNamedGrant(t *testing.T) {
	handler := newTestClient(t, callbackAuthority).ValidationHandler(testCatalog())
	got := callValidation(t, handler, testCallbackToken, validationBody("agent-b", "ilekun.server", `{"server":"files","access":"purge"}`, sessionHour))
	checkAcceptable(t, got.response, sessionHour)
	if string(got.response.CanonicalPayload) != `{"server":"files","access":"purge"}` {
		t.Fatalf("canonical %s", got.response.CanonicalPayload)
	}
	summary := got.response.Display.Summary
	for _, want := range []string{"purge_all, shred", "Deletes files for good.", "Read and write grants don't cover"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary %q lacks %q", summary, want)
		}
	}
	var about map[string]any
	_ = json.Unmarshal(got.response.AdditionalData, &about)
	if about["grant"] != "purge" || about["server"] != "files" || len(about["tools"].([]any)) != 2 {
		t.Fatalf("additional data %s", got.response.AdditionalData)
	}
	// Only the server's own grants are accepted, and only for it.
	for _, payload := range []string{`{"server":"files","access":"admin"}`, `{"server":"open","access":"purge"}`} {
		if got := callValidation(t, handler, testCallbackToken, validationBody("agent-b", "ilekun.server", payload, sessionHour)); got.response.Valid || got.response.RejectionCode != "capability_invalid" {
			t.Fatalf("%s: %+v", payload, got.response)
		}
	}
}

func TestNamedGrantDisplayCountsLongLists(t *testing.T) {
	tools := make([]string, 200)
	for i := range tools {
		tools[i] = fmt.Sprintf("tool_number_%03d", i)
	}
	text := namedGrantDisplay("agent-b", target{Alias: "files", DisplayName: "Team files"}, core.NamedGrant{Name: "purge", Description: "Deletes."}, tools, false)
	if len(text.Summary) > maximumSummaryBytes || !strings.Contains(text.Summary, "200 tools, listed in the details") {
		t.Fatalf("summary %q", text.Summary)
	}
	text = namedGrantDisplay("agent-b", target{Alias: "gh", DisplayName: "GitHub"}, core.NamedGrant{Name: "extra", Description: "The rest."}, nil, true)
	if !strings.Contains(text.Summary, "every tool the operator hasn't assigned another grant") {
		t.Fatalf("catch-all summary %q", text.Summary)
	}
}

func TestValidationRejectsManagementCapabilities(t *testing.T) {
	handler := newTestClient(t, callbackAuthority).ValidationHandler(testCatalog())
	many := func(n int, item func(int) string) string {
		items := make([]string, n)
		for i := range items {
			items[i] = item(i)
		}
		return strings.Join(items, ",")
	}
	for name, test := range map[string]struct{ capType, payload, requested, code string }{
		"removed manage type":    {"ilekun.manage", `{"action":"assign","server":"files"}`, agentHour, "capability_invalid"},
		"read other resource":    {"ilekun.read", `{"resource":"files"}`, agentHour, "capability_invalid"},
		"read extra key":         {"ilekun.read", `{"resource":"ilekun","servers":["files"]}`, agentHour, "capability_invalid"},
		"install existing":       {"ilekun.server.install", `{"servers":[{"server":"open","url":"https://open.example/mcp"}]}`, agentHour, "capability_invalid"},
		"install no url":         {"ilekun.server.install", `{"servers":[{"server":"docs"}]}`, agentHour, "capability_invalid"},
		"install alias only":     {"ilekun.server.install", `{"servers":["docs"]}`, agentHour, "capability_invalid"},
		"install bad alias":      {"ilekun.server.install", `{"servers":[{"server":"Docs","url":"https://docs.example/mcp"}]}`, agentHour, "capability_invalid"},
		"install ilekun":         {"ilekun.server.install", `{"servers":[{"server":"ilekun","url":"https://docs.example/mcp"}]}`, agentHour, "capability_invalid"},
		"install nebartva":       {"ilekun.server.install", `{"servers":[{"server":"nebartva","url":"https://docs.example/mcp"}]}`, agentHour, "capability_invalid"},
		"install plain http":     {"ilekun.server.install", `{"servers":[{"server":"docs","url":"http://docs.example/mcp"}]}`, agentHour, "capability_invalid"},
		"install spaced url":     {"ilekun.server.install", `{"servers":[{"server":"docs","url":" https://docs.example/mcp"}]}`, agentHour, "capability_invalid"},
		"install long url":       {"ilekun.server.install", `{"servers":[{"server":"docs","url":"https://docs.example/` + strings.Repeat("a", 600) + `"}]}`, agentHour, "capability_invalid"},
		"install userinfo":       {"ilekun.server.install", `{"servers":[{"server":"docs","url":"https://u:p@docs.example/mcp"}]}`, agentHour, "capability_invalid"},
		"install repeated alias": {"ilekun.server.install", `{"servers":[{"server":"docs","url":"https://docs.example/mcp"},{"server":"docs","url":"https://other.example/mcp"}]}`, agentHour, "capability_invalid"},
		"install one existing":   {"ilekun.server.install", `{"servers":[{"server":"docs","url":"https://docs.example/mcp"},{"server":"files","url":"https://files.example/mcp"}]}`, agentHour, "capability_invalid"},
		"install extra key":      {"ilekun.server.install", `{"servers":[{"server":"docs","url":"https://docs.example/mcp","kind":"open"}]}`, agentHour, "capability_invalid"},
		"install standing":       {"ilekun.server.install", `{"servers":[{"server":"docs","url":"https://docs.example/mcp"}]}`, standing, "standing_unsupported"},
		"install too long to show": {"ilekun.server.install", `{"servers":[` + many(3, func(i int) string {
			return fmt.Sprintf(`{"server":"docs%d","url":"https://docs.example/%s"}`, i, strings.Repeat("p", 400))
		}) + `]}`, agentHour, "capability_invalid"},
		"manage missing":         {"ilekun.server.manage", `{"servers":["docs"]}`, agentHour, "capability_invalid"},
		"manage one missing":     {"ilekun.server.manage", `{"servers":["files","docs"]}`, agentHour, "capability_invalid"},
		"manage ilekun":          {"ilekun.server.manage", `{"servers":["ilekun"]}`, agentHour, "capability_invalid"},
		"manage nebartva":        {"ilekun.server.manage", `{"servers":["nebartva"]}`, agentHour, "capability_invalid"},
		"manage empty":           {"ilekun.server.manage", `{"servers":[]}`, agentHour, "capability_invalid"},
		"manage null":            {"ilekun.server.manage", `{"servers":null}`, agentHour, "capability_invalid"},
		"manage repeated":        {"ilekun.server.manage", `{"servers":["files","files"]}`, agentHour, "capability_invalid"},
		"manage string":          {"ilekun.server.manage", `{"servers":"files"}`, agentHour, "capability_invalid"},
		"manage too many":        {"ilekun.server.manage", `{"servers":[` + many(17, func(i int) string { return fmt.Sprintf(`"s%d"`, i) }) + `]}`, agentHour, "capability_invalid"},
		"manage with identities": {"ilekun.server.manage", `{"identities":["agent-b"],"servers":["files"]}`, agentHour, "capability_invalid"},
		"manage standing":        {"ilekun.server.manage", `{"servers":["files"]}`, standing, "standing_unsupported"},
		"assign nebartva":        {"ilekun.profile.assign", `{"identities":["agent-b"],"servers":["nebartva"]}`, agentHour, "capability_invalid"},
		"assign missing server":  {"ilekun.profile.assign", `{"identities":["agent-b"],"servers":["docs"]}`, agentHour, "capability_invalid"},
		"assign no identities":   {"ilekun.profile.assign", `{"servers":["files"]}`, agentHour, "capability_invalid"},
		"assign no servers":      {"ilekun.profile.assign", `{"identities":["agent-b"]}`, agentHour, "capability_invalid"},
		"assign missing token":   {"ilekun.profile.assign", `{"identities":["ilekun.desk"],"servers":["files"]}`, agentHour, "capability_invalid"},
		"assign missing profile": {"ilekun.profile.assign", `{"identities":["vega@new"],"servers":["files"]}`, agentHour, "capability_invalid"},
		"assign malformed":       {"ilekun.profile.assign", `{"identities":["Agent-B!"],"servers":["files"]}`, agentHour, "capability_invalid"},
		"assign gateway":         {"ilekun.profile.assign", `{"identities":["ilekun.gateway"],"servers":["files"]}`, agentHour, "capability_invalid"},
		"create existing token":  {"ilekun.profile.create", `{"identities":["ilekun.laptop"]}`, agentHour, "capability_invalid"},
		"create known agent":     {"ilekun.profile.create", `{"identities":["agent-b"]}`, agentHour, "capability_invalid"},
		"create existing prof":   {"ilekun.profile.create", `{"identities":["vega@notes"]}`, agentHour, "capability_invalid"},
		"create orphan profile":  {"ilekun.profile.create", `{"identities":["ilekun.desk@ci"]}`, agentHour, "capability_invalid"},
		"create one existing":    {"ilekun.profile.create", `{"identities":["ilekun.desk","ilekun.laptop"]}`, agentHour, "capability_invalid"},
		"create with servers":    {"ilekun.profile.create", `{"identities":["ilekun.desk"],"servers":["files"]}`, agentHour, "capability_invalid"},
		"create standing":        {"ilekun.profile.create", `{"identities":["ilekun.desk"]}`, standing, "standing_unsupported"},
		"manage id missing":      {"ilekun.profile.manage", `{"identities":["ilekun.desk"]}`, agentHour, "capability_invalid"},
		"manage id unnamed":      {"ilekun.profile.manage", `{"identities":["nova"]}`, agentHour, "capability_invalid"},
		"manage id no profile":   {"ilekun.profile.manage", `{"identities":["vega@new"]}`, agentHour, "capability_invalid"},
		"manage id repeated":     {"ilekun.profile.manage", `{"identities":["agent-b","agent-b"]}`, agentHour, "capability_invalid"},
		"manage id standing":     {"ilekun.profile.manage", `{"identities":["agent-b"]}`, standing, "standing_unsupported"},
	} {
		got := callValidation(t, handler, testCallbackToken, validationBody("agent-b", test.capType, test.payload, test.requested))
		if got.status != http.StatusOK || got.response.Valid || got.response.RejectionCode != test.code {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
	}
}

func TestValidationManagementCapabilities(t *testing.T) {
	handler := newTestClient(t, callbackAuthority).ValidationHandler(testCatalog())
	long := "https://docs.example/" + strings.Repeat("p", 480)
	for _, test := range []struct {
		capType, payload, canonical string
		words                       []string
	}{
		{"ilekun.server.install", `{"servers":[{"url":"https://docs.example/mcp","server":"docs"}]}`, `{"servers":[{"server":"docs","url":"https://docs.example/mcp"}]}`,
			[]string{"Install docs", `"docs" at https://docs.example/mcp`}},
		{"ilekun.server.install", `{"servers":[{"server":"docs","url":"` + long + `"}]}`, `{"servers":[{"server":"docs","url":"` + long + `"}]}`, []string{long}},
		{"ilekun.server.install", `{"servers":[{"server":"docs","url":"https://docs.example/mcp"},{"server":"weather","url":"http://127.0.0.1:8080/mcp"}]}`, "",
			[]string{"Install 2 servers", `"docs" at https://docs.example/mcp`, `"weather" at http://127.0.0.1:8080/mcp`}},
		{"ilekun.server.manage", `{"servers":["files"]}`, `{"servers":["files"]}`, []string{"Team files", `"files" (Team files)`, "remove"}},
		{"ilekun.server.manage", `{"servers":["inventory","open","local"]}`, `{"servers":["inventory","open","local"]}`, []string{"3 servers", `"inventory" (Doc Store)`, `"open"`, `"local"`}},
		{"ilekun.profile.assign", `{"servers":["files","ilekun"],"identities":["vega","ilekun.laptop","vega@notes","nova"]}`,
			`{"identities":["vega","ilekun.laptop","vega@notes","nova"],"servers":["files","ilekun"]}`,
			[]string{`"files" (Team files)`, `"ilekun" (Ilekun management)`, "agent vega;", "token principal ilekun.laptop", "profile vega@notes", "agent nova (not yet known to Ilekun)"}},
		{"ilekun.profile.create", `{"identities":["ilekun.desk","vega@new","nova","vega"]}`, `{"identities":["ilekun.desk","vega@new","nova","vega"]}`,
			[]string{"token principal ilekun.desk", "profile vega@new", "agent nova", "agent vega", "returned to agent-b once"}},
		// A new token principal and a profile of it, in one grant.
		{"ilekun.profile.create", `{"identities":["ilekun.desk@ci","ilekun.desk"]}`, `{"identities":["ilekun.desk@ci","ilekun.desk"]}`,
			[]string{"profile ilekun.desk@ci", "token principal ilekun.desk"}},
		{"ilekun.profile.manage", `{"identities":["ilekun.laptop","vega@notes","agent-b","vega"]}`, `{"identities":["ilekun.laptop","vega@notes","agent-b","vega"]}`,
			[]string{"token principal ilekun.laptop", "profile vega@notes", "agent agent-b", "agent vega", "revokes the old one"}},
	} {
		got := callValidation(t, handler, testCallbackToken, validationBody("agent-b", test.capType, test.payload, agentHour))
		checkAcceptable(t, got.response, agentHour)
		if got.response.CanonicalType != test.capType || (test.canonical != "" && string(got.response.CanonicalPayload) != test.canonical) {
			t.Fatalf("%s canonical=%s", test.payload, got.response.CanonicalPayload)
		}
		for _, o := range got.response.ApprovalOptions {
			if o.Standing {
				t.Fatalf("standing offered for %s", test.payload)
			}
		}
		text := got.response.Display.Title + "\n" + got.response.Display.Summary
		for _, word := range test.words {
			if !strings.Contains(text, word) {
				t.Errorf("%s %s: display lacks %q: %s", test.capType, test.payload, word, text)
			}
		}
	}
	// Every target is in the additional data too.
	got := callValidation(t, handler, testCallbackToken, validationBody("agent-b", "ilekun.profile.assign", `{"identities":["agent-b","ilekun.laptop"],"servers":["files","ilekun"]}`, sessionHour))
	var details managementDetails
	decodeInto(t, got.response.AdditionalData, &details)
	if len(details.Servers) != 2 || details.Servers[0] != (target{Alias: "files", DisplayName: "Team files", Kind: "granted", Enabled: true}) || details.Servers[1].Kind != "builtin" ||
		len(details.Identities) != 2 || details.Identities[0].ID != "agent-b" || details.Identities[1].Kind != "token" {
		t.Fatalf("additional data=%s", got.response.AdditionalData)
	}
	got = callValidation(t, handler, testCallbackToken, validationBody("agent-b", "ilekun.server.install", `{"servers":[{"server":"docs","url":"`+long+`"}]}`, agentHour))
	decodeInto(t, got.response.AdditionalData, &details)
	if len(details.Servers) != 1 || details.Servers[0] != (target{Alias: "docs", DisplayName: "docs", Kind: "new", URL: long}) {
		t.Fatalf("install additional data=%s", got.response.AdditionalData)
	}

	// Read grants may be standing, for agents and token principals.
	for _, requested := range []string{sessionHour, standing} {
		got = callValidation(t, handler, testCallbackToken, validationBody("agent-b", "ilekun.read", `{"resource":"ilekun"}`, requested))
		checkAcceptable(t, got.response, requested)
		if string(got.response.CanonicalPayload) != `{"resource":"ilekun"}` || !strings.Contains(got.response.Display.Summary, "can't change anything") {
			t.Fatalf("read: %s", got.raw)
		}
	}
	got = callValidation(t, handler, testCallbackToken, validationBody("ilekun.dev-laptop", "ilekun.read", `{"resource":"ilekun"}`, standing))
	checkAcceptable(t, got.response, standing)
	// Token principals ask with agent scope, as for every grant.
	got = callValidation(t, handler, testCallbackToken, validationBody("ilekun.dev-laptop", "ilekun.server.manage", `{"servers":["files"]}`, sessionHour))
	if got.response.Valid || got.response.RejectionCode != "scope_unsupported" {
		t.Fatalf("token principal session scope: %s", got.raw)
	}
}

func TestValidationIdentityCatalogFailure(t *testing.T) {
	cat := testCatalog()
	handler := newTestClient(t, callbackAuthority).ValidationHandler(&failingIdentities{cat})
	got := callValidation(t, handler, testCallbackToken, validationBody("agent-b", "ilekun.profile.manage", `{"identities":["agent-b"]}`, agentHour))
	if got.status != http.StatusServiceUnavailable || strings.Contains(got.raw, "database") {
		t.Fatalf("identity lookup failure: %d %s", got.status, got.raw)
	}
}

// failingIdentities fails identity lookups only.
type failingIdentities struct{ *fakeCatalog }

func (failingIdentities) LookupIdentity(context.Context, string) (store.Identity, error) {
	return store.Identity{}, errors.New("database closed")
}

func TestBounded(t *testing.T) {
	if bounded("short", 10) != "short" {
		t.Fatal("short string changed")
	}
	long := strings.Repeat("é", 100)
	cut := bounded(long, 51)
	if len(cut) > 51 || !utf8.ValidString(cut) || !strings.HasSuffix(cut, "…") {
		t.Fatalf("cut=%q (%d bytes)", cut, len(cut))
	}
	handler := newTestClient(t, callbackAuthority).ValidationHandler(&fakeCatalog{servers: map[string]core.Server{
		"files": {Alias: "files", DisplayName: strings.Repeat("Ä", 400), Kind: core.KindGranted},
	}})
	got := callValidation(t, handler, testCallbackToken, validationBody("agent-b", "ilekun.server", `{"server":"files","access":"read"}`, sessionHour))
	checkAcceptable(t, got.response, sessionHour)
	if !bytes.HasSuffix([]byte(got.response.Display.Title), []byte("…")) {
		t.Fatalf("title not shortened: %q", got.response.Display.Title)
	}
}
