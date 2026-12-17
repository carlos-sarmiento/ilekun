package ui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// These cover the UI's side of the auth gateway's browser identity contract with
// gateway-shaped headers. They are validation, not a system test: the real
// reverse proxy, auth gateway and identity provider path is exercised only
// in deployment.

// serveAs sends GET /servers with the allowed operator's headers, changed by
// edit.
func serveAs(h *harness, edit func(http.Header)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://ilekun.example/servers", nil)
	r.RemoteAddr = proxyIP
	setIdentity(r)
	if edit != nil {
		edit(r.Header)
	}
	rec := httptest.NewRecorder()
	h.ui.ServeHTTP(rec, r)
	return rec
}

func groups(value string) func(http.Header) {
	return func(h http.Header) { h.Set("X-Auth-Groups", value) }
}

func TestAllowedGroupMembersAreAdmitted(t *testing.T) {
	h := newHarnessBrowser(t, nil, `
browser:
  host: ilekun.example
  issuer: https://id.example.test
  trusted_proxy_ips: [10.1.2.3]
  allowed_groups: [ops, admins]
`, "")
	for _, g := range []string{"admins", "ops", "family,ops", "admins,ops"} {
		if rec := serveAs(h, groups(g)); rec.Code != 200 {
			t.Fatalf("groups %q: %d", g, rec.Code)
		}
	}
}

func TestGroupsWithoutAnAllowedOneGet403(t *testing.T) {
	h := newHarness(t, nil)
	for _, g := range []string{"", "family", "Admins", "admins-team", "family,users"} {
		rec := serveAs(h, groups(g))
		if rec.Code != 403 || !strings.Contains(rec.Body.String(), "group_not_allowed") {
			t.Fatalf("groups %q: %d %s", g, rec.Code, rec.Body)
		}
	}
	if !strings.Contains(h.logs.String(), `"subject":"`+subject+`"`) {
		t.Fatalf("refusal not logged with the subject: %s", h.logs)
	}
}

func TestEmptyOrMissingAllowedGroupsAdmitNobody(t *testing.T) {
	for name, browser := range map[string]string{
		"empty":   "\nbrowser:\n  host: ilekun.example\n  issuer: https://id.example.test\n  trusted_proxy_ips: [10.1.2.3]\n  allowed_groups: []\n",
		"missing": "\nbrowser:\n  host: ilekun.example\n  issuer: https://id.example.test\n  trusted_proxy_ips: [10.1.2.3]\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarnessBrowser(t, nil, browser, "")
			if rec := serveAs(h, nil); rec.Code != 403 {
				t.Fatalf("status %d", rec.Code)
			}
			if !strings.Contains(h.logs.String(), "admits nobody") {
				t.Fatalf("no startup warning: %s", h.logs)
			}
		})
	}
}

func TestMalformedGroupsHeaderGets401(t *testing.T) {
	h := newHarness(t, nil)
	many := make([]string, 33)
	for i := range many {
		many[i] = fmt.Sprintf("g%d", i)
	}
	for _, g := range []string{",admins", "admins,", "admins,,family", " admins", "admins ", "admins, family",
		"admins,admins", "adm ins", "admins;family", "admins/ops", strings.Repeat("a", 65), strings.Join(many, ",")} {
		rec := serveAs(h, groups(g))
		if rec.Code != 401 || !strings.Contains(rec.Body.String(), "authentication_required") {
			t.Fatalf("groups %q: %d %s", g, rec.Code, rec.Body)
		}
	}
	if rec := serveAs(h, func(h http.Header) { h.Del("X-Auth-Groups") }); rec.Code != 401 {
		t.Fatalf("missing groups: %d", rec.Code)
	}
	if rec := serveAs(h, func(h http.Header) { h.Add("X-Auth-Groups", "admins") }); rec.Code != 401 {
		t.Fatalf("duplicate groups: %d", rec.Code)
	}
	ok := make([]string, 32)
	copy(ok, many)
	ok[31] = "admins"
	if rec := serveAs(h, groups(strings.Join(ok, ","))); rec.Code != 200 {
		t.Fatalf("32 groups: %d", rec.Code)
	}
}

func TestIncompleteOrForeignIdentityGets401(t *testing.T) {
	h := newHarness(t, nil)
	set := func(name, value string) func(http.Header) { return func(h http.Header) { h.Set(name, value) } }
	del := func(name string) func(http.Header) { return func(h http.Header) { h.Del(name) } }
	add := func(name, value string) func(http.Header) { return func(h http.Header) { h.Add(name, value) } }
	cases := map[string]func(http.Header){
		"no kind":           del("X-Auth-Kind"),
		"agent kind":        set("X-Auth-Kind", "agent"),
		"service kind":      set("X-Auth-Kind", "service"),
		"kind case":         set("X-Auth-Kind", "Human"),
		"no issuer":         del("X-Auth-Issuer"),
		"other issuer":      set("X-Auth-Issuer", "https://id.example.test/"),
		"nebartva issuer":   set("X-Auth-Issuer", "nebartva"),
		"no subject":        del("X-Auth-Subject"),
		"empty subject":     set("X-Auth-Subject", ""),
		"padded subject":    set("X-Auth-Subject", " "+subject),
		"no session":        del("X-Auth-Session"),
		"empty session":     set("X-Auth-Session", ""),
		"two kinds":         add("X-Auth-Kind", "human"),
		"two issuers":       add("X-Auth-Issuer", issuer),
		"two subjects":      add("X-Auth-Subject", subject),
		"two sessions":      add("X-Auth-Session", session),
		"authorization":     set("Authorization", "Bearer ilk_token"),
		"agent session":     set("Agent-Session", "assertion"),
		"nebartva request":  set("Nebartva-Request", "attestation"),
		"empty credential":  set("Authorization", ""),
		"browser-operator":  func(h http.Header) { h.Set("X-Auth-Kind", "agent"); h.Set("X-Auth-Issuer", "nebartva") },
		"non-ascii subject": set("X-Auth-Subject", "sübject"),
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			if rec := serveAs(h, edit); rec.Code != 401 {
				t.Fatalf("status %d", rec.Code)
			}
		})
	}
}

func TestDisplayNameDecoding(t *testing.T) {
	cases := []struct {
		raw  []string
		want string
	}{
		{[]string{"Carlos%20Sarmiento"}, "Carlos Sarmiento"},
		{[]string{"Ana+Mar%C3%ADa"}, "Ana+María"},
		{[]string{"plain"}, "plain"},
		{nil, ""},
		{[]string{""}, ""},
		{[]string{"a", "b"}, ""},
		{[]string{"%ZZ"}, ""},
		{[]string{"trailing%"}, ""},
		{[]string{"%C3%28"}, ""},
		{[]string{"line%0Abreak"}, ""},
		{[]string{"zero%E2%80%8Bwidth"}, ""},
		{[]string{"%20padded"}, ""},
		{[]string{"Sá"}, ""},
		{[]string{strings.Repeat("a", 257)}, ""},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, v := range c.raw {
			h.Add("X-Auth-Name", v)
		}
		if got := decodeDisplayName(h); got != c.want {
			t.Fatalf("%q: got %q, want %q", c.raw, got, c.want)
		}
	}
}

// auditLine returns the one JSON log line with msg.
func auditLine(t *testing.T, h *harness, msg string) map[string]any {
	t.Helper()
	var found map[string]any
	for _, line := range strings.Split(strings.TrimSpace(h.logs.String()), "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) == nil && entry["msg"] == msg {
			if found != nil {
				t.Fatalf("two %q lines", msg)
			}
			found = entry
		}
	}
	if found == nil {
		t.Fatalf("no %q line in %s", msg, h.logs)
	}
	return found
}

func TestAuditRecordsHumanPrincipalAndDecodedName(t *testing.T) {
	h := newHarness(t, nil)
	r := httptest.NewRequest(http.MethodPost, "https://ilekun.example/principals", strings.NewReader(url.Values{"name": {"audit"}, "csrf": {h.ui.csrfToken(operator)}}.Encode()))
	r.RemoteAddr = proxyIP
	setIdentity(r)
	r.Header.Set("X-Auth-Name", "Ad%C3%A1+%E5%B1%B1%E7%94%B0")
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ui.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	op, _ := auditLine(t, h, "token principal created")["operator"].(map[string]any)
	if op["principal"] != "human:"+subject || op["name"] != "Adá+山田" {
		t.Fatalf("audit operator: %v", op)
	}
}

func TestAuditAndPageFallBackToSubjectLabel(t *testing.T) {
	h := newHarness(t, nil)
	rec := h.post(t, "/principals", url.Values{"name": {"fallback"}})
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	// setIdentity's name decodes; the page shows it, escaped, with the
	// principal beside it.
	expect(t, h.get(t, "/servers"), 200, `title="Signed-in operator human:`+subject+`">Carlos Sarmiento<`)

	page := serveAs(h, func(h http.Header) { h.Set("X-Auth-Name", "bad%ZZname") })
	expect(t, page, 200, ">human:0f4c2a9e<")
	escaped := serveAs(h, func(h http.Header) { h.Set("X-Auth-Name", "%3Cb%3Ex%3C%2Fb%3E") })
	expect(t, escaped, 200, ">&lt;b&gt;x&lt;/b&gt;<")

	r := httptest.NewRequest(http.MethodPost, "https://ilekun.example/principals/fallback/delete", strings.NewReader(url.Values{"csrf": {h.ui.csrfToken(operator)}}.Encode()))
	r.RemoteAddr = proxyIP
	setIdentity(r)
	r.Header.Del("X-Auth-Name")
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ui.ServeHTTP(rec, r)
	if rec.Code != 303 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	op, _ := auditLine(t, h, "principal deleted")["operator"].(map[string]any)
	if op["principal"] != "human:"+subject || op["name"] != "human:0f4c2a9e" {
		t.Fatalf("audit operator: %v", op)
	}
}

func TestBrowserAPIRefusesNativeCredentialsAndOtherSessions(t *testing.T) {
	h := newHarness(t, nil)
	api := func(edit func(*http.Request)) int {
		r := httptest.NewRequest(http.MethodPost, "https://ilekun.example/api/assignments", strings.NewReader(`{"principal":"agent-b","server":"ilekun","assigned":true}`))
		r.RemoteAddr = proxyIP
		setIdentity(r)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(CSRFHeader, h.ui.csrfToken(operator))
		edit(r)
		rec := httptest.NewRecorder()
		h.ui.ServeHTTP(rec, r)
		return rec.Code
	}
	// the browser identity contract forwards a native Authorization unchanged
	// and asserts no human: it never rides a browser session here.
	if code := api(func(r *http.Request) { r.Header.Set("Authorization", "Bearer ilk_token") }); code != 401 {
		t.Fatalf("Authorization with identity: %d", code)
	}
	if code := api(func(r *http.Request) { r.Header.Set("Nebartva-Request", "attestation") }); code != 401 {
		t.Fatalf("attestation with identity: %d", code)
	}
	// A CSRF token from another login session of the same human fails.
	if code := api(func(r *http.Request) { r.Header.Set("X-Auth-Session", "another-login-session") }); code != 403 {
		t.Fatalf("cross-session CSRF: %d", code)
	}
	if code := api(func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }); code != 403 {
		t.Fatalf("cross-site fetch: %d", code)
	}
	if code := api(func(r *http.Request) {}); code != 200 {
		t.Fatalf("valid browser API write: %d", code)
	}
	if code := api(func(r *http.Request) { r.Header.Set("X-Auth-Groups", "family") }); code != 403 {
		t.Fatalf("non-member: %d", code)
	}
}
