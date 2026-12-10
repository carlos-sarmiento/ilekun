package nebartva

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServiceGrantStatus(t *testing.T) {
	for _, tc := range []struct {
		name, body   string
		code         int
		fail, active bool
	}{
		{"active", `{"grant_id":"g","active":true,"expires_at":123,"revoked_at":null}`, 200, false, true},
		{"nullable", `{"grant_id":"g","active":true,"expires_at":null,"revoked_at":null}`, 200, false, true},
		{"revoked", `{"grant_id":"g","active":false,"expires_at":123,"revoked_at":122}`, 200, false, false},
		{"missing", ``, 404, false, false},
		{"outage", ``, 503, true, false},
		{"mismatch", `{"grant_id":"other","active":true,"expires_at":123,"revoked_at":null}`, 200, true, false},
		{"missing nullable", `{"grant_id":"g","active":true,"expires_at":123}`, 200, true, false},
		{"null active", `{"grant_id":"g","active":null,"expires_at":123,"revoked_at":null}`, 200, true, false},
		{"duplicate", `{"grant_id":"g","active":false,"active":true,"expires_at":123,"revoked_at":null}`, 200, true, false},
		{"trailing", `{"grant_id":"g","active":true,"expires_at":123,"revoked_at":null}{}`, 200, true, false},
		{"revoked active", `{"grant_id":"g","active":true,"expires_at":123,"revoked_at":122}`, 200, true, false},
		{"oversize", strings.Repeat(" ", 64*1024+1), 200, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/v1/grants/g" || r.Header.Get("Authorization") != "Bearer "+testServiceToken || r.Header.Get("Nebartva-Request") != "" {
					t.Errorf("unexpected status request: %s %s %v", r.Method, r.URL.Path, r.Header)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer hs.Close()
			fakeTransports.Store(hs.URL, hs.Client().Transport)
			defer fakeTransports.Delete(hs.URL)
			got, err := newTestClient(t, hs.URL).GrantStatus(context.Background(), "g")
			if (err != nil) != tc.fail || (!tc.fail && (got.GrantID != "g" || got.Active != tc.active)) {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}
