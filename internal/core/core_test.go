package core

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestCheckDiscoveryAllowsOnlyDiscovery(t *testing.T) {
	for _, method := range []string{"initialize", "notifications/initialized", "server/discover", "ping",
		"tools/list", "prompts/list", "resources/list", "resources/templates/list", "skills/list"} {
		body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{"cursor":"page-2"}}`
		if err := CheckDiscovery(http.MethodPost, []byte(body)); err != nil {
			t.Errorf("%s refused: %v", method, err)
		}
	}
	if len(DiscoveryMethods) != 9 {
		t.Fatalf("DiscoveryMethods has %d entries; the test lists 9", len(DiscoveryMethods))
	}
	// Every other method of either protocol generation, and anything that
	// isn't one JSON-RPC request.
	refused := map[string]string{
		"tools/call":                           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`,
		"prompts/get":                          `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"x"}}`,
		"resources/read":                       `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"x"}}`,
		"resources/subscribe":                  `{"jsonrpc":"2.0","id":1,"method":"resources/subscribe","params":{"uri":"x"}}`,
		"resources/unsubscribe":                `{"jsonrpc":"2.0","id":1,"method":"resources/unsubscribe","params":{"uri":"x"}}`,
		"completion/complete":                  `{"jsonrpc":"2.0","id":1,"method":"completion/complete"}`,
		"logging/setLevel":                     `{"jsonrpc":"2.0","id":1,"method":"logging/setLevel","params":{"level":"debug"}}`,
		"tasks/get":                            `{"jsonrpc":"2.0","id":1,"method":"tasks/get"}`,
		"tasks/list":                           `{"jsonrpc":"2.0","id":1,"method":"tasks/list"}`,
		"tasks/result":                         `{"jsonrpc":"2.0","id":1,"method":"tasks/result"}`,
		"tasks/update":                         `{"jsonrpc":"2.0","id":1,"method":"tasks/update"}`,
		"tasks/cancel":                         `{"jsonrpc":"2.0","id":1,"method":"tasks/cancel"}`,
		"subscriptions/listen":                 `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen"}`,
		"skills/get":                           `{"jsonrpc":"2.0","id":1,"method":"skills/get"}`,
		"roots/list":                           `{"jsonrpc":"2.0","id":1,"method":"roots/list"}`,
		"sampling/createMessage":               `{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage"}`,
		"elicitation/create":                   `{"jsonrpc":"2.0","id":1,"method":"elicitation/create"}`,
		"notifications/cancelled":              `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
		"notifications/roots/list_changed":     `{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`,
		"notifications/progress":               `{"jsonrpc":"2.0","method":"notifications/progress"}`,
		"unknown method":                       `{"jsonrpc":"2.0","id":1,"method":"tools/lists"}`,
		"method with different case key":       `{"jsonrpc":"2.0","id":1,"METHOD":"tools/list"}`,
		"method not a string":                  `{"jsonrpc":"2.0","id":1,"method":["tools/list"]}`,
		"response":                             `{"jsonrpc":"2.0","id":1,"result":{}}`,
		"batch":                                `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`,
		"empty body":                           ``,
		"not JSON":                             `tools/list`,
		"later duplicate key is a call":        `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}`,
		"trailing call after discovery object": `{"jsonrpc":"2.0","id":1,"method":"tools/list"}{"method":"tools/call"}`,
	}
	for name, body := range refused {
		if err := CheckDiscovery(http.MethodPost, []byte(body)); !errors.Is(err, ErrDiscoveryOnly) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
		if err := CheckDiscovery(method, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)); !errors.Is(err, ErrDiscoveryOnly) {
			t.Errorf("HTTP %s: %v", method, err)
		}
	}
}

func TestCatalogKeys(t *testing.T) {
	if k := (Principal{ID: "auden"}).CatalogKey(); k != "auden" {
		t.Errorf("main catalog key %q", k)
	}
	if k := (Principal{ID: "auden", Profile: "pr-checks"}).CatalogKey(); k != "auden@pr-checks" {
		t.Errorf("profile catalog key %q", k)
	}
	for key, want := range map[string][2]string{"agent-b": {"agent-b", ""}, "agent-b@hooks": {"agent-b", "hooks"}, "ilekun.workstation@ci": {"ilekun.workstation", "ci"}} {
		if id, profile := SplitCatalogKey(key); id != want[0] || profile != want[1] {
			t.Errorf("SplitCatalogKey(%q) = %q, %q", key, id, profile)
		}
	}
	for _, ok := range []string{"a", "0", "nightly-jobs", "a-", strings.Repeat("a", 32)} {
		if !ValidProfileName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "-a", "A", "a_b", "a.b", "a@b", "a/b", strings.Repeat("a", 33)} {
		if ValidProfileName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
