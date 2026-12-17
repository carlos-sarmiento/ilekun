//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

// ui drives Ilekun's operator UI the way a reverse proxy plus a browser would: from
// a trusted proxy address, with the auth gateway's verified human headers, the
// CSRF token from the page and an exact Origin.
type ui struct {
	t      *testing.T
	e      *Env
	client *http.Client
	csrf   string
}

var (
	csrfMeta  = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)">`)
	tokenCode = regexp.MustCompile(`<code id="token">(ilk_[A-Za-z0-9_-]{43})</code>`)
)

// setGatewayIdentity adds the verified human headers the auth gateway forwards
// to both Ilekun's and Nebartva's operator UIs.
func setGatewayIdentity(request *http.Request) {
	for name, value := range map[string]string{
		"X-Auth-Kind":    "human",
		"X-Auth-Issuer":  operatorIssuer,
		"X-Auth-Subject": operatorGatewayID,
		"X-Auth-Session": operatorSessionID,
		"X-Auth-Groups":  "admins",
		"X-Auth-Name":    "E2E%20Operator",
	} {
		request.Header.Set(name, value)
	}
}

func (e *Env) ui(t *testing.T) *ui {
	u := &ui{t: t, e: e, client: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       60 * time.Second,
	}}
	_, body := u.get("/status")
	m := csrfMeta.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no CSRF token on /status:\n%s", body)
	}
	u.csrf = html.UnescapeString(m[1])
	return u
}

func (u *ui) request(method, path string, body io.Reader) (int, http.Header, string) {
	u.t.Helper()
	request, _ := http.NewRequest(method, u.e.ilekunURL+path, body)
	setGatewayIdentity(request)
	if method != http.MethodGet {
		request.Header.Set("Origin", u.e.ilekunURL)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	response, err := u.client.Do(request)
	if err != nil {
		u.t.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	return response.StatusCode, response.Header, string(raw)
}

func (u *ui) get(path string) (int, string) {
	u.t.Helper()
	status, _, body := u.request(http.MethodGet, path, nil)
	if status != http.StatusOK {
		u.t.Fatalf("GET %s: %d\n%s", path, status, body)
	}
	return status, body
}

// post submits a form and requires a 303 redirect (or 200 when ok200).
func (u *ui) post(path string, form url.Values, ok200 bool) string {
	u.t.Helper()
	form.Set("csrf", u.csrf)
	status, header, body := u.request(http.MethodPost, path, strings.NewReader(form.Encode()))
	want := http.StatusSeeOther
	if ok200 {
		want = http.StatusOK
	}
	if status != want {
		u.t.Fatalf("POST %s: %d (want %d) %s\n%s", path, status, want, header.Get("Location"), uiError(body))
	}
	return body
}

// uiError extracts the error text of a rendered page, falling back to the
// whole body.
func uiError(body string) string {
	if i := strings.Index(body, `class="flash err"`); i >= 0 {
		end := strings.Index(body[i:], "</")
		if end > 0 {
			return html.UnescapeString(body[i : i+end])
		}
	}
	return tail(body, 3000)
}

type serverSpec struct {
	Alias, Kind, Transport, URL, Generation string
	Command, Env, Credentials               string
	NebartvaService                         string
}

func (u *ui) addServer(s serverSpec) {
	u.t.Helper()
	if s.Generation == "" {
		s.Generation = "auto"
	}
	form := url.Values{
		"allow_temporary_access": {"on"}, "description": {"E2E MCP fixture."}, "alias": {s.Alias}, "display_name": {"E2E " + s.Alias}, "kind": {s.Kind}, "transport": {s.Transport},
		"url": {s.URL}, "command": {s.Command}, "env": {s.Env}, "credentials": {s.Credentials},
		"nebartva_service": {s.NebartvaService}, "generation": {s.Generation}, "isolation": {"shared"}, "enabled": {"on"},
	}
	u.post("/servers", form, false)
}

// createPrincipal creates a token principal and returns the token shown
// once.
func (u *ui) createPrincipal(name string) string {
	u.t.Helper()
	body := u.post("/principals", url.Values{"name": {name}}, true)
	m := tokenCode.FindStringSubmatch(body)
	if m == nil {
		u.t.Fatalf("no token on the creation page:\n%s", body)
	}
	return m[1]
}

func (u *ui) assign(principal, alias string, assign bool) {
	u.t.Helper()
	value := "0"
	if assign {
		value = "1"
	}
	u.post("/assignments", url.Values{"principal": {principal}, "server": {alias}, "assign": {value}}, false)
}

func (u *ui) setCredential(alias, name, value string) {
	u.t.Helper()
	u.post("/servers/"+alias+"/credentials/set", url.Values{"name": {name}, "value": {value}}, false)
}

// allPages fetches every operator page, including each server's page.
func (u *ui) allPages(aliases []string) map[string]string {
	pages := map[string]string{}
	for _, path := range []string{"/servers", "/principals", "/assignments", "/activity", "/status"} {
		_, pages[path] = u.get(path)
	}
	for _, alias := range aliases {
		_, pages["/servers/"+alias] = u.get("/servers/" + alias)
	}
	return pages
}

// nebartvaOperator drives Nebartva's operator API.
type nebartvaOperator struct {
	t *testing.T
	e *Env
}

type snapshot struct {
	CSRF     string `json:"csrf"`
	Snapshot struct {
		PendingRequests []map[string]any `json:"pending_requests"`
		ActiveGrants    []map[string]any `json:"active_grants"`
	} `json:"snapshot"`
}

func (n nebartvaOperator) request(method, path string, body any, csrf string) (int, []byte) {
	n.t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(mustJSON(body))
	}
	request, _ := http.NewRequest(method, n.e.nbPublic+path, reader)
	request.Host = nebartvaHost
	setGatewayIdentity(request)
	if csrf != "" {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", nebartvaOrigin)
		request.Header.Set("X-Nebartva-CSRF", csrf)
	}
	status, _, raw := do(n.t, request)
	return status, raw
}

func (n nebartvaOperator) snapshot() snapshot {
	n.t.Helper()
	status, raw := n.request(http.MethodGet, "/operator/api/snapshot", nil, "")
	var s snapshot
	if status != http.StatusOK || json.Unmarshal(raw, &s) != nil {
		n.t.Fatalf("operator snapshot %d: %s", status, raw)
	}
	return s
}

// pending returns the pending request with the given ID.
func (n nebartvaOperator) pending(requestID string) (map[string]any, string) {
	n.t.Helper()
	s := n.snapshot()
	for _, item := range s.Snapshot.PendingRequests {
		if item["id"] == requestID {
			return item, s.CSRF
		}
	}
	n.t.Fatalf("request %s is not pending: %s", requestID, mustJSON(s.Snapshot.PendingRequests))
	return nil, ""
}

// decide approves or denies a pending request with its first option.
func (n nebartvaOperator) decide(requestID string, approve bool) map[string]any {
	n.t.Helper()
	item, csrf := n.pending(requestID)
	status, raw := n.request(http.MethodPost, "/operator/api/decisions", map[string]any{
		"request_id": requestID, "decision_nonce": item["decision_nonce"], "option_index": 0, "approve": approve}, csrf)
	if status != http.StatusOK {
		n.t.Fatalf("decision %d: %s", status, raw)
	}
	return item
}

// authorityRequestGrant calls request_grant on Nebartva's authority MCP as
// agent-a, with an operator-channel approval proof.
func (e *Env) authorityRequestGrant(t *testing.T, service, capType string, payload any) (int, []byte) {
	t.Helper()
	now := time.Now().Unix()
	proof, err := mint.ApprovalSession(e.agentKey, mint.ApprovalSessionClaims{AgentID: agentID, SessionID: "agent-a-session", RuntimeID: agentRuntime,
		IssuedAt: now, ExpiresAt: now + 300, ApprovalChannel: &mint.OperatorChannel})
	if err != nil {
		t.Fatal(err)
	}
	body := mustJSON(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "request_grant", "arguments": map[string]any{
		"purpose": "Ilekun E2E", "service": service, "type": capType, "payload": payload, "scope": "agent", "standing": false, "ttl_seconds": 3600}}})
	request, _ := http.NewRequest(http.MethodPost, e.nbPublic+"/mcp", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(mint.ApprovalProofHeader, proof)
	status, _, raw := do(t, request)
	return status, raw
}

// agentRequestGrant asks for a grant as agent-a and returns the pending
// request's ID.
func (e *Env) agentRequestGrant(t *testing.T, service, capType string, payload any) string {
	t.Helper()
	status, raw := e.authorityRequestGrant(t, service, capType, payload)
	if status != http.StatusOK {
		t.Fatalf("authority request_grant %d: %s", status, raw)
	}
	var envelope struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &envelope) != nil || len(envelope.Result.Content) != 1 {
		t.Fatalf("authority request_grant: %s", raw)
	}
	var result map[string]any
	_ = json.Unmarshal([]byte(envelope.Result.Content[0].Text), &result)
	if envelope.Result.IsError || result["state"] != "pending" {
		t.Fatalf("authority request_grant: %s", raw)
	}
	id, _ := result["request_id"].(string)
	return id
}

// uiHealth extracts the health facts of a server page for diagnostics.
func uiHealth(body string) string {
	if i := strings.Index(body, "Health"); i >= 0 {
		return tail(body[i:min(len(body), i+1500)], 1500)
	}
	return tail(body, 1500)
}
