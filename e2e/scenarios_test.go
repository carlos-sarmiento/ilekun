//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// suite holds what the scenarios share. They run in order on one
// environment, like an operator's day.
type suite struct {
	e          *Env
	token      string // ilekun.e2e
	doomed     string // ilekun.doomed, revoked in scenario f
	credential string // current value of creds/apikey
	pidFile    string
	aliases    []string
}

const (
	mainPrincipal   = "ilekun.e2e"
	doomedPrincipal = "ilekun.doomed"
)

var transferTools = []string{"ilekun__file_services", "ilekun__sign_http_request"}

func baselineTools() []string { return append(append([]string{}, grantTools...), transferTools...) }

var grantTools = []string{"nebartva__grant_status", "nebartva__list_services", "nebartva__release_grant", "nebartva__request_grant"}

func fixtureTools(aliases ...string) []string {
	var out []string
	for _, alias := range aliases {
		out = append(out, alias+"__echo", alias+"__write_note")
	}
	return out
}

func sameSet(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	seen := map[string]int{}
	for _, v := range want {
		seen[v]++
	}
	for _, v := range got {
		if seen[v] == 0 {
			return false
		}
		seen[v]--
	}
	return true
}

func TestE2E(t *testing.T) {
	e := startEnv(t)
	s := &suite{e: e}
	if !t.Run("provision", s.provision) {
		t.FailNow()
	}
	t.Run("gateway_discovery", s.gatewayDiscovery)
	t.Run("grant_callback", s.grantCallback)
	t.Run("a_token_principal_eras", s.tokenEras)
	t.Run("b_granted_server", s.granted)
	t.Run("c_attested_agent", s.agent)
	t.Run("c2_profiles", s.profiles)
	t.Run("c3_agent_grant_tools", s.agentGrantTools)
	t.Run("d_management", s.management)
	t.Run("d2_server_management", s.serverManagement)
	t.Run("d3_identity_management", s.identityManagement)
	t.Run("d4_temporary_access", s.temporaryAccess)
	t.Run("g_stdio_restart", s.stdioRestart)
	t.Run("e_restart_keeps_sessions", s.restart)
	t.Run("f_revocation", s.revocation)
	t.Run("h_gateway_disabled", s.gatewayDisabled)
}

// provision installs every server, sets a credential, creates the token
// principals and assigns servers, all through the operator UI.
func (s *suite) provision(t *testing.T) {
	e := s.e
	u := e.ui(t)
	s.pidFile = filepath.Join(e.dir, "stdio.pid")
	u.addServer(serverSpec{Alias: "legacy", Kind: "open", Transport: "http", URL: e.fx.legacy.http.URL})
	u.addServer(serverSpec{Alias: "modern", Kind: "open", Transport: "http", URL: e.fx.modern.http.URL})
	u.addServer(serverSpec{Alias: "creds", Kind: "open", Transport: "http", URL: e.fx.creds.http.URL, Credentials: "apikey=Authorization"})
	u.addServer(serverSpec{Alias: "stdio", Kind: "open", Transport: "stdio", Command: e.bin.stdio, Env: "E2E_PID_FILE=" + s.pidFile})
	u.addServer(serverSpec{Alias: "ledger", Kind: "granted", Transport: "http", URL: e.fx.ledger.http.URL})
	u.addServer(serverSpec{Alias: "vault", Kind: "nebartva", Transport: "http", URL: e.fx.vault.http.URL, NebartvaService: vaultServiceID})
	s.aliases = []string{"legacy", "modern", "creds", "stdio", "ledger", "vault"}

	s.credential = "Bearer e2e-initial-" + randomSecret(t)
	e.fx.creds.requireAuth(s.credential)
	u.setCredential("creds", "apikey", s.credential)

	s.token = u.createPrincipal("e2e")
	s.doomed = u.createPrincipal("doomed")

	for _, alias := range []string{"legacy", "creds", "stdio"} {
		u.assign(mainPrincipal, alias, true)
	}
	u.assign(doomedPrincipal, "legacy", true)
	for _, alias := range []string{"legacy", "ledger", "vault"} {
		u.assign(agentID, alias, true)
	}

	pages := u.allPages(s.aliases)
	for path, body := range pages {
		if strings.Contains(body, s.credential) || strings.Contains(body, strings.TrimPrefix(s.credential, "Bearer ")) {
			t.Errorf("%s shows the credential value", path)
		}
		if strings.Contains(body, s.token) || strings.Contains(body, s.doomed) {
			t.Errorf("%s shows a bearer token after creation", path)
		}
	}
	for _, alias := range s.aliases {
		if !strings.Contains(pages["/servers"], alias) {
			t.Errorf("/servers does not list %s", alias)
		}
	}
	if !strings.Contains(pages["/status"], e.ilekunPub) {
		t.Errorf("/status does not show the signing public key %s", e.ilekunPub)
	}
	for _, id := range []string{mainPrincipal, doomedPrincipal, agentID} {
		if !strings.Contains(pages["/assignments"], id) {
			t.Errorf("/assignments has no row for %s", id)
		}
	}
	t.Logf("provisioned %d servers, principals %s and %s, agent %s; signing key %s", len(s.aliases), mainPrincipal, doomedPrincipal, agentID, e.ilekunPub)
}

// grantCallback: agent-a asks Nebartva for an ilekun.server grant; Nebartva
// validates it through Ilekun's /.well-known/nebartva/validate over HTTPS;
// the operator approves it in Nebartva.
func (s *suite) grantCallback(t *testing.T) {
	e := s.e
	n := nebartvaOperator{t: t, e: e}
	id := e.agentRequestGrant(t, "ilekun", "ilekun.server", map[string]string{"server": "ledger", "access": "read"})
	item := n.decide(id, true)
	display, _ := item["display"].(map[string]any)
	title, _ := display["title"].(string)
	if item["agent_id"] != agentID || item["service_id"] != "ilekun" || !strings.Contains(title, "ledger") {
		t.Fatalf("pending request from Ilekun's callback: %s", mustJSON(item))
	}
	t.Logf("Ilekun's validation callback rendered %q for %s; approved", title, agentID)

	if granted := s.grantedFor(t, agentID); granted < 1 {
		t.Fatalf("no active grant for %s after approval", agentID)
	}

	// A capability for a server that is not installed is refused by
	// Ilekun's callback, so Nebartva never shows it to the operator.
	status, raw := e.authorityRequestGrant(t, "ilekun", "ilekun.server", map[string]string{"server": "nosuch", "access": "read"})
	if status != http.StatusOK || !strings.Contains(string(raw), "validation_rejected") {
		t.Fatalf("request for an unknown server: %d %s", status, raw)
	}
	t.Logf("request for an unknown server rejected by the callback: validation_rejected")
}

func (s *suite) grantedFor(t *testing.T, agent string) int {
	n := nebartvaOperator{t: t, e: s.e}
	count := 0
	for _, grant := range n.snapshot().Snapshot.ActiveGrants {
		if grant["agent_id"] == agent {
			count++
		}
	}
	return count
}

// tokenEras is scenario (a).
func (s *suite) tokenEras(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	bearer := bearerTransport{token: s.token, base: http.DefaultTransport}
	clients := []*client{
		e.connect(t, "claude-code-legacy", v20251125, bearer),
		e.connect(t, "codex", v20250618, bearer),
		e.connect(t, "claude-code-modern", v20260728, bearer),
	}
	want := append(baselineTools(), fixtureTools("legacy", "creds", "stdio")...)
	for i, c := range clients {
		if got, asked := c.protocol(), []string{v20251125, v20250618, v20260728}[i]; got != asked {
			t.Errorf("%s negotiated %q, asked %q", c.name, got, asked)
		}
		if got := c.toolNames(); !sameSet(got, want) {
			t.Errorf("%s tools = %v, want %v", c.name, got, want)
		}
	}
	for _, c := range clients {
		if text := c.mustCall("creds__echo", map[string]any{"message": c.name}); text != "creds:"+c.name {
			t.Errorf("%s creds__echo = %q", c.name, text)
		}
	}
	if got := e.fx.creds.seenAuth(); got != s.credential {
		t.Errorf("creds upstream saw Authorization %q, want the stored credential", got)
	}
	if text := clients[0].mustCall("legacy__echo", map[string]any{"message": "x"}); text != "legacy:x" {
		t.Errorf("legacy__echo = %q", text)
	}
	if text := clients[2].mustCall("stdio__echo", map[string]any{"message": "x"}); !strings.HasPrefix(text, "stdio:x:pid=") {
		t.Errorf("stdio__echo = %q", text)
	}
	t.Logf("three eras see %d tools each and call an open server with the credential injected", len(want))

	e.ui(t).assign(mainPrincipal, "modern", true)
	for _, c := range clients {
		if !c.waitToolsChanged(20 * time.Second) {
			t.Errorf("%s (%s) got no tools/list_changed after the assignment", c.name, c.protocol())
			continue
		}
		names := c.toolNames()
		if !contains(names, "modern__echo") {
			t.Errorf("%s does not see modern__echo after list_changed: %v", c.name, names)
			continue
		}
		if text := c.mustCall("modern__echo", map[string]any{"message": c.name}); text != "modern:"+c.name {
			t.Errorf("%s modern__echo = %q", c.name, text)
		}
	}
	for _, c := range clients {
		for _, name := range c.toolNames() {
			if strings.HasPrefix(name, "ledger__") || strings.HasPrefix(name, "vault__") || (strings.HasPrefix(name, "ilekun__") && !contains(transferTools, name)) {
				t.Errorf("%s sees unassigned tool %s", c.name, name)
			}
		}
	}
	t.Logf("list_changed reached legacy GET streams and the modern listen stream; new tools callable")
}

// granted is scenario (b).
func (s *suite) granted(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	e.ui(t).assign(mainPrincipal, "ledger", true)
	c := e.connect(t, "claude-code", v20251125, bearerTransport{token: s.token, base: http.DefaultTransport})
	if names := c.toolNames(); !contains(names, "ledger__echo") || !contains(names, "ledger__write_note") {
		t.Fatalf("granted server not visible before any grant: %v", names)
	}
	text, isError := c.call("ledger__echo", map[string]any{"message": "balance"})
	if !isError || !strings.Contains(text, "ilekun.server") || !strings.Contains(text, "ledger") || !strings.Contains(text, "read") {
		t.Fatalf("ledger__echo without a grant: isError=%v %q", isError, text)
	}
	if e.fx.ledger.callCount("echo") != 0 {
		t.Fatalf("a denied call reached the upstream")
	}
	t.Logf("denied without a grant: %s", text)

	result := c.mustCall("nebartva__request_grant", map[string]any{"purpose": "Read the ledger", "service": "ilekun", "type": "ilekun.server",
		"payload": map[string]string{"server": "ledger", "access": "read"}, "scope": "agent", "standing": false, "ttl_seconds": 3600})
	var grant map[string]any
	if json.Unmarshal([]byte(result), &grant) != nil || grant["state"] != "pending" {
		t.Fatalf("nebartva__request_grant: %s", result)
	}
	item := nebartvaOperator{t: t, e: e}.decide(grant["request_id"].(string), true)
	if item["agent_id"] != mainPrincipal {
		t.Fatalf("pending request names %v, want %s", item["agent_id"], mainPrincipal)
	}
	t.Logf("request_grant through the built-in reached the operator channel as %s; approved", mainPrincipal)

	if text := c.mustCall("ledger__echo", map[string]any{"message": "balance"}); text != "ledger:balance" {
		t.Fatalf("ledger__echo after approval = %q", text)
	}
	text, isError = c.call("ledger__write_note", map[string]any{"note": "transfer"})
	if !isError || !strings.Contains(text, "ilekun.server") || !strings.Contains(text, "write") {
		t.Fatalf("ledger__write_note with only a read grant: isError=%v %q", isError, text)
	}
	if e.fx.ledger.callCount("write_note") != 0 {
		t.Fatalf("a denied write reached the upstream")
	}
	status := c.mustCall("nebartva__grant_status", map[string]any{})
	if !strings.Contains(status, "ilekun.server") {
		t.Errorf("grant_status does not list the grant: %s", status)
	}
	t.Logf("read allowed after approval; write still denied: %s", text)
}

// agent is scenario (c).
func (s *suite) agent(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	signer := &agentTransport{e: e, base: http.DefaultTransport}
	c := e.connect(t, "agent-a", v20251125, signer)
	// Agents have the nebartva grant tools too.
	want := append(append(fixtureTools("legacy", "ledger"), "vault__read_secret", "vault__whoami"), baselineTools()...)
	if got := c.toolNames(); !sameSet(got, want) {
		agents, rejected := e.fx.vault.seen()
		_, page := e.ui(t).get("/servers/vault")
		t.Fatalf("agent-a tools = %v, want %v (vault verified %v, rejected %v; server page: %s)", got, want, agents, rejected, uiHealth(page))
	}
	if text := c.mustCall("legacy__echo", map[string]any{"message": "agent-a"}); text != "legacy:agent-a" {
		t.Fatalf("legacy__echo = %q", text)
	}
	if text := c.mustCall("ledger__echo", map[string]any{"message": "agent-a"}); text != "ledger:agent-a" {
		t.Errorf("ledger__echo with agent-a's read grant = %q", text)
	}
	if text, isError := c.call("ledger__write_note", map[string]any{"note": "x"}); !isError || !strings.Contains(text, "write") {
		t.Errorf("ledger__write_note with agent-a's read grant: isError=%v %q", isError, text)
	}
	if text := c.mustCall("vault__whoami", map[string]any{}); text != "vault:caller="+agentID {
		t.Errorf("vault__whoami through the relay = %q", text)
	}
	text, isError := c.call("vault__read_secret", map[string]any{"name": "alpha"})
	if !isError || !strings.Contains(text, "no_matching_grant") {
		t.Errorf("vault__read_secret before the vault grant: isError=%v %q", isError, text)
	}
	id := e.agentRequestGrant(t, vaultServiceID, vaultCapability, map[string]string{"secret": "alpha"})
	nebartvaOperator{t: t, e: e}.decide(id, true)
	if text := c.mustCall("vault__read_secret", map[string]any{"name": "alpha"}); text != "vault:secret:alpha=granted:"+agentID+" relay=ilekun" {
		t.Errorf("vault__read_secret after approval = %q", text)
	}
	agents, rejected := e.fx.vault.seen()
	if len(rejected) > 0 {
		t.Errorf("the vault rejected relayed attestations: %v", rejected)
	}
	t.Logf("agent-a authenticated, listed %d tools, called open and granted tools, and the vault accepted %d relayed attestations", len(want), len(agents))

	// A replayed inbound attestation is rejected.
	sent, ok := signer.lastPOST(`"legacy__echo"`)
	if !ok {
		t.Fatal("no signed legacy__echo request recorded")
	}
	replay, _ := http.NewRequest(http.MethodPost, e.ilekunURL+"/mcp", strings.NewReader(string(sent.Body)))
	replay.Header = sent.Header.Clone()
	code, _, body := do(t, replay)
	if code != http.StatusUnauthorized {
		t.Errorf("replayed attestation: %d %s (want 401)", code, body)
	}
	t.Logf("replayed attestation answered %d", code)

	// A token principal reaches the vault with Ilekun's own attestation.
	e.ui(t).assign(mainPrincipal, "vault", true)
	tc := e.connect(t, "claude-code", v20251125, bearerTransport{token: s.token, base: http.DefaultTransport})
	if text := tc.mustCall("vault__whoami", map[string]any{}); text != "vault:caller="+mainPrincipal {
		t.Errorf("vault__whoami as the token principal = %q", text)
	}
	if text, isError := tc.call("vault__read_secret", map[string]any{"name": "beta"}); !isError || !strings.Contains(text, "no_matching_grant") {
		t.Errorf("vault__read_secret as the token principal before a grant: isError=%v %q", isError, text)
	}
	result := tc.mustCall("nebartva__request_grant", map[string]any{"purpose": "Read vault secret beta", "service": vaultServiceID, "type": vaultCapability,
		"payload": map[string]string{"secret": "beta"}, "scope": "agent", "standing": false, "ttl_seconds": 3600})
	var grant map[string]any
	if json.Unmarshal([]byte(result), &grant) != nil || grant["state"] != "pending" {
		t.Fatalf("nebartva__request_grant for the vault: %s", result)
	}
	nebartvaOperator{t: t, e: e}.decide(grant["request_id"].(string), true)
	if text := tc.mustCall("vault__read_secret", map[string]any{"name": "beta"}); text != "vault:secret:beta=granted:"+mainPrincipal+" relay=" {
		t.Errorf("vault__read_secret as the token principal after approval = %q", text)
	}
	t.Logf("vault's request-authorize include_principal named %s (relay ilekun) and %s (Ilekun-signed, no relay)", agentID, mainPrincipal)
}

// management is scenario (d): the token principal reads Ilekun's
// configuration after an ilekun.read grant, assigns two servers to another
// principal under one ilekun.profile.assign grant that lists both, but not a
// third, and sets a credential with update_server under an
// ilekun.server.manage grant.
func (s *suite) management(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	u := e.ui(t)
	u.assign(mainPrincipal, "ilekun", true)
	c := e.connect(t, "claude-code", v20251125, bearerTransport{token: s.token, base: http.DefaultTransport})
	n := nebartvaOperator{t: t, e: e}
	var outputs []string

	// Reads need ilekun.read.
	text, isError := c.call("ilekun__list_servers", map[string]any{})
	if !isError || !strings.Contains(text, `"type":"ilekun.read"`) || !strings.Contains(text, `{"resource":"ilekun"}`) {
		t.Fatalf("list_servers without a grant: isError=%v %q", isError, text)
	}
	s.requestGrant(t, c, n, "ilekun.read", map[string]any{"resource": "ilekun"})

	assign := map[string]any{"principal": doomedPrincipal, "server": "modern"}
	text, isError = c.call("ilekun__assign_server", assign)
	if !isError || !strings.Contains(text, `"type":"ilekun.profile.assign"`) || !strings.Contains(text, `"identities":["`+doomedPrincipal+`"]`) ||
		!strings.Contains(text, `"servers":["modern"]`) || !strings.Contains(text, "allow_target_subset") {
		t.Fatalf("assign_server without a grant: isError=%v %q", isError, text)
	}
	t.Logf("assign_server denied: %s", text)
	// One grant lists two servers; each call names one of them.
	item := s.requestGrant(t, c, n, "ilekun.profile.assign", map[string]any{"identities": []string{doomedPrincipal}, "servers": []string{"modern", "creds"}})
	if display := string(mustJSON(item["display"])); !strings.Contains(display, `\"modern\"`) || !strings.Contains(display, `\"creds\"`) || !strings.Contains(display, doomedPrincipal) {
		t.Errorf("the approver was not shown every target: %s", display)
	}
	outputs = append(outputs, c.mustCall("ilekun__assign_server", assign))
	outputs = append(outputs, c.mustCall("ilekun__assign_server", map[string]any{"principal": doomedPrincipal, "server": "creds"}))
	if text, isError := c.call("ilekun__assign_server", map[string]any{"principal": doomedPrincipal, "server": "ledger"}); !isError || !strings.Contains(text, "denied") {
		t.Fatalf("assign_server of a third server: isError=%v %q", isError, text)
	}
	outputs = append(outputs, c.mustCall("ilekun__unassign_server", map[string]any{"principal": doomedPrincipal, "server": "creds"}))
	listed := c.mustCall("ilekun__list_assignments", map[string]any{"principal": doomedPrincipal})
	if !strings.Contains(listed, `"server": "modern"`) || strings.Contains(listed, `"server": "creds"`) || strings.Contains(listed, `"server": "ledger"`) {
		t.Errorf("list_assignments after assign_server: %s", listed)
	}
	outputs = append(outputs, listed)

	newValue := "Bearer e2e-rotated-" + randomSecret(t)
	set := map[string]any{"server": "creds", "credentials": map[string]any{"apikey": newValue}}
	text, isError = c.call("ilekun__update_server", set)
	if !isError || !strings.Contains(text, `"type":"ilekun.server.manage"`) || !strings.Contains(text, `"servers":["creds"]`) {
		t.Fatalf("update_server without a grant: isError=%v %q", isError, text)
	}
	outputs = append(outputs, text)
	s.requestGrant(t, c, n, "ilekun.server.manage", map[string]any{"servers": []string{"creds"}})
	e.fx.creds.requireAuth(newValue)
	outputs = append(outputs, c.mustCall("ilekun__update_server", set))
	old := s.credential
	s.credential = newValue
	if text := c.mustCall("creds__echo", map[string]any{"message": "rotated"}); text != "creds:rotated" {
		t.Fatalf("creds__echo after update_server = %q", text)
	}
	if got := e.fx.creds.seenAuth(); got != newValue {
		t.Fatalf("creds upstream saw %q after the change", got)
	}
	for _, tool := range []string{"ilekun__list_servers", "ilekun__list_principals", "ilekun__list_assignments"} {
		outputs = append(outputs, c.mustCall(tool, map[string]any{}))
	}
	secrets := []string{newValue, strings.TrimPrefix(newValue, "Bearer "), old, strings.TrimPrefix(old, "Bearer ")}
	for _, out := range outputs {
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Errorf("a management tool returned a credential value: %s", out)
			}
		}
	}
	for path, body := range u.allPages(s.aliases) {
		for _, secret := range secrets {
			if strings.Contains(body, secret) {
				t.Errorf("UI page %s shows a credential value", path)
			}
		}
	}
	for _, secret := range secrets[1:2] {
		if strings.Contains(e.ilekunLog.String(), secret) {
			t.Errorf("the Ilekun log contains the credential value")
		}
	}
	t.Logf("reads after ilekun.read; one assign grant listing two servers allowed both and not a third; the credential set by update_server reached the upstream and no tool, page or log shows it")
}

// requestGrant requests an agent-scoped one-hour grant with this payload
// for the token principal of c, has the operator approve it in Nebartva,
// and returns the request as the approver saw it.
func (s *suite) requestGrant(t *testing.T, c *client, n nebartvaOperator, capType string, payload any) map[string]any {
	t.Helper()
	result := c.mustCall("nebartva__request_grant", map[string]any{"purpose": "Manage Ilekun", "service": "ilekun", "type": capType,
		"payload": payload, "scope": "agent", "standing": false, "ttl_seconds": 3600})
	var grant map[string]any
	if json.Unmarshal([]byte(result), &grant) != nil || grant["state"] != "pending" {
		t.Fatalf("request_grant %s %s: %s", capType, mustJSON(payload), result)
	}
	return n.decide(grant["request_id"].(string), true)
}

func (s *suite) stdioRestart(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	c := e.connect(t, "claude-code", v20251125, bearerTransport{token: s.token, base: http.DefaultTransport})
	first := c.mustCall("stdio__echo", map[string]any{"message": "before"})
	pid := readPID(t, s.pidFile)
	if !strings.HasSuffix(first, "pid="+strconv.Itoa(pid)) {
		t.Fatalf("stdio__echo %q does not come from pid %d", first, pid)
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	// A call racing the exit is not required to succeed; Ilekun restarts the
	// child with a backoff of at least 1 s.
	text, isError := c.call("stdio__echo", map[string]any{"message": "racing"})
	t.Logf("call right after SIGKILL: isError=%v %q", isError, text)
	newPID := pid
	for time.Since(start) < 15*time.Second {
		if newPID = readPID(t, s.pidFile); newPID != pid {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if newPID == pid {
		t.Logf("no eager restart within 15s; the next call has to start the child")
	}
	text, isError = c.call("stdio__echo", map[string]any{"message": "after"})
	if isError || !strings.HasPrefix(text, "stdio:after:pid=") {
		t.Fatalf("call after the restart: isError=%v %q", isError, text)
	}
	if got := readPID(t, s.pidFile); got == pid || !strings.HasSuffix(text, "pid="+strconv.Itoa(got)) {
		t.Fatalf("answer %q is not from a new child (old %d, pid file %d)", text, pid, got)
	}
	t.Logf("stdio child %d killed; restarted as %d after %v; next call answered by it", pid, newPID, time.Since(start).Round(time.Millisecond))
}

func readPID(t *testing.T, path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

// restart is scenario (e).
func (s *suite) restart(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	r := e.raw(t, http.Header{"Authorization": {"Bearer " + s.token}})
	r.initialize(v20251125)
	status, before := r.toolNames()
	if status != http.StatusOK || len(before) == 0 {
		t.Fatalf("tools/list before the restart: %d %v", status, before)
	}
	e.restartIlekun()
	status, after := r.toolNames()
	if status != http.StatusOK || !sameSet(after, before) {
		t.Fatalf("tools/list on session %s… after the restart: %d %v (before %v)", r.session[:8], status, after, before)
	}
	code, _, answer := r.post(map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "legacy__echo", "arguments": map[string]any{"message": "restart"}}})
	if code != http.StatusOK || !strings.Contains(string(mustJSON(answer)), "legacy:restart") {
		t.Fatalf("tools/call after the restart: %d %v", code, answer)
	}
	t.Logf("legacy session from before the restart lists %d tools and calls legacy__echo after it", len(after))
}

// revocation is scenario (f).
func (s *suite) revocation(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	r := e.raw(t, http.Header{"Authorization": {"Bearer " + s.doomed}})
	r.initialize(v20251125)
	if status, names := r.toolNames(); status != http.StatusOK || !contains(names, "legacy__echo") {
		t.Fatalf("doomed tools/list: %d %v", status, names)
	}
	status, ended, cancel := r.stream()
	defer cancel()
	if status != http.StatusOK {
		t.Fatalf("GET stream: %d", status)
	}
	select {
	case err := <-ended:
		t.Fatalf("stream ended before revocation: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	credential := http.Header{"Authorization": {"Bearer " + s.doomed}}
	listenStatus, messages, stopListen := e.listen(t, credential)
	defer stopListen()
	if listenStatus != http.StatusOK {
		t.Fatalf("subscriptions/listen: %d", listenStatus)
	}
	select {
	case m := <-messages:
		if m["method"] != "notifications/subscriptions/acknowledged" {
			t.Fatalf("first listen message: %v", m)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no acknowledgement on the listen stream")
	}

	e.ui(t).post("/principals/doomed/revoke", url.Values{}, false)
	select {
	case <-ended:
		t.Logf("legacy GET stream ended after revocation")
	case <-time.After(15 * time.Second):
		t.Errorf("legacy GET stream still open 15s after revocation")
	}
	deadline := time.After(15 * time.Second)
	completed := false
	for done := false; !done; {
		select {
		case m, ok := <-messages:
			if !ok {
				done = true
				break
			}
			if result, _ := m["result"].(map[string]any); result["resultType"] == "complete" {
				completed = true
			}
		case <-deadline:
			t.Errorf("modern listen stream still open 15s after revocation")
			done = true
		}
	}
	if completed {
		t.Logf("modern listen stream ended with resultType complete")
	} else {
		t.Errorf("modern listen stream ended without a complete result")
	}
	if status, names := r.toolNames(); status == http.StatusOK {
		t.Errorf("revoked session still answers tools/list: %v", names)
	} else {
		t.Logf("revoked session answers %d", status)
	}
	fresh := e.raw(t, http.Header{"Authorization": {"Bearer " + s.doomed}})
	code, _, _ := fresh.post(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": v20251125, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "e2e", "version": "1"}}})
	if code != http.StatusUnauthorized {
		t.Errorf("initialize with the revoked token: %d, want 401", code)
	}
}
