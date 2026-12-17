package nebartva

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/httpserver"
)

const revocationBody = `{"grant_id":"grt_123","revoked_at":"2026-11-05T12:00:00Z","reason":"operator revoked"}`

func callRevocation(handler http.Handler, method, path, authorization, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func TestRevocationHandler(t *testing.T) {
	handler := newTestClient(t, callbackAuthority).RevocationHandler()
	path := httpserver.RevocationsPath
	bearer := "Bearer " + testCallbackToken
	if w := callRevocation(handler, http.MethodPost, path, bearer, revocationBody); w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Fatalf("valid notice: %d %q", w.Code, w.Body)
	}
	for name, body := range map[string]string{
		// Nebartva sends revoked_at as Unix seconds today.
		"unix seconds":     `{"grant_id":"grt_1","revoked_at":1793880000,"reason":"operator revoked"}`,
		"no revoked_at":    `{"grant_id":"grt_1"}`,
		"null revoked_at":  `{"grant_id":"grt_1","revoked_at":null,"reason":"x"}`,
		"offset timestamp": `{"grant_id":"grt_1","revoked_at":"2026-11-05T13:00:00+01:00"}`,
		// Unknown fields are tolerated so Nebartva can add some.
		"extra field": `{"grant_id":"grt_1","revoked_at":"2026-11-05T12:00:00Z","reason":"","extra":1}`,
	} {
		if w := callRevocation(handler, http.MethodPost, path, bearer, body); w.Code != http.StatusNoContent {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	for name, authorization := range map[string]string{
		"missing":       "",
		"wrong":         "Bearer wrong",
		"service token": "Bearer " + testServiceToken,
		"not bearer":    "Basic " + testCallbackToken,
		"empty bearer":  "Bearer ",
	} {
		if w := callRevocation(handler, http.MethodPost, path, authorization, revocationBody); w.Code != http.StatusUnauthorized {
			t.Errorf("%s token: %d", name, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(revocationBody))
	r.Header.Add("Authorization", bearer)
	r.Header.Add("Authorization", bearer)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("two Authorization headers: %d", w.Code)
	}
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		if w := callRevocation(handler, method, path, bearer, ""); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost {
			t.Errorf("%s: %d", method, w.Code)
		}
	}
	for name, body := range map[string]string{
		"empty":        "",
		"not json":     "grant",
		"array":        `[]`,
		"null":         `null`,
		"no grant id":  `{"revoked_at":"2026-11-05T12:00:00Z","reason":"x"}`,
		"wrong type":   `{"grant_id":1,"revoked_at":"2026-11-05T12:00:00Z","reason":"x"}`,
		"truncated":    `{"grant_id":"grt_1"`,
		"empty grant":  `{"grant_id":"","revoked_at":1793880000}`,
		"bad time":     `{"grant_id":"grt_1","revoked_at":"yesterday"}`,
		"float time":   `{"grant_id":"grt_1","revoked_at":1.5}`,
		"bool time":    `{"grant_id":"grt_1","revoked_at":true}`,
		"reason type":  `{"grant_id":"grt_1","reason":7}`,
		"trailing obj": revocationBody + `{}`,
	} {
		if w := callRevocation(handler, http.MethodPost, path, bearer, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	big := `{"grant_id":"grt_1","reason":"` + strings.Repeat("x", 16*1024) + `"}`
	if w := callRevocation(handler, http.MethodPost, path, bearer, big); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: %d", w.Code)
	}
	unconfigured := newTestClient(t, "")
	if w := callRevocation(unconfigured.RevocationHandler(), http.MethodPost, path, bearer, revocationBody); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured: %d", w.Code)
	}
}

// TestWellKnownCallbackRoutes drives the real router with the real
// callback handlers: the standard paths reach them at the origin root and
// the operator UI (which would answer 403) never sees them, while the
// retired /grants/validate path no longer reaches the validation handler.
func TestWellKnownCallbackRoutes(t *testing.T) {
	client := newTestClient(t, callbackAuthority)
	ui := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Route", "ui")
		w.WriteHeader(http.StatusForbidden)
	})
	router := httpserver.Handler(httpserver.Options{
		MCP:               http.NotFoundHandler(),
		GrantsValidate:    client.ValidationHandler(testCatalog()),
		GrantsRevocations: client.RevocationHandler(),
		UI:                ui,
	})
	bearer := "Bearer " + testCallbackToken
	body := validationBody("agent-b", "ilekun.server", `{"server":"files","access":"read"}`, sessionHour)

	standard := callRevocation(router, http.MethodPost, httpserver.ValidatePath, bearer, body)
	legacy := callRevocation(router, http.MethodPost, "/grants/validate", bearer, body)
	if standard.Code != http.StatusOK || !strings.Contains(standard.Body.String(), `"valid":true`) {
		t.Fatalf("well-known validate: %d %s", standard.Code, standard.Body)
	}
	if legacy.Header().Get("X-Route") != "ui" || strings.Contains(legacy.Body.String(), `"valid"`) {
		t.Fatalf("retired /grants/validate reached the callback: %d %s", legacy.Code, legacy.Body)
	}
	if w := callRevocation(router, http.MethodPost, httpserver.RevocationsPath, bearer, revocationBody); w.Code != http.StatusNoContent {
		t.Fatalf("well-known revocations: %d %s", w.Code, w.Body)
	}
	for _, path := range []string{httpserver.ValidatePath, httpserver.RevocationsPath} {
		for _, authorization := range []string{"", "Bearer wrong"} {
			w := callRevocation(router, http.MethodPost, path, authorization, revocationBody)
			if w.Code != http.StatusUnauthorized || w.Header().Get("X-Route") != "" {
				t.Errorf("%s with %q: %d route %q", path, authorization, w.Code, w.Header().Get("X-Route"))
			}
		}
		if w := callRevocation(router, http.MethodGet, path, bearer, ""); w.Code != http.StatusMethodNotAllowed || w.Header().Get("X-Route") != "" {
			t.Errorf("GET %s: %d", path, w.Code)
		}
	}
}
