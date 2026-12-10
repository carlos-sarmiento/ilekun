package core

import (
	"encoding/json"
	"testing"
)

func TestCompanionRoutesAreExact(t *testing.T) {
	c := CompanionRoutes{Origin: "https://passwords.example.test", Routes: []string{"POST /v1/password/prepare", "POST /v1/password/acquire"}}
	if !c.Allows("POST", "/v1/password/acquire") {
		t.Fatal("advertised route denied")
	}
	for _, route := range []string{"GET /v1/password/acquire", "POST /v1/records/commit", "POST /v1/password/acquire?x=1", "POST //v1/password/acquire", "POST /v1/password/../password/acquire", "POST /v1/password/%61cquire", "POST /v1/password/acquire/", "POST /v1/password/*"} {
		method, target := "POST", route[5:]
		if route[:3] == "GET" {
			method, target = "GET", route[4:]
		}
		if c.Allows(method, target) {
			t.Fatalf("unadvertised route allowed: %q", route)
		}
	}
	c.Origin = ""
	if c.Allows("POST", "/v1/password/acquire") {
		t.Fatal("route allowed without an origin")
	}
}

func TestParseCompanionRoutes(t *testing.T) {
	routes, err := ParseCompanionRoutes(json.RawMessage(`{"routes":["POST /v1/password/prepare","POST /v1/password/acquire"]}`))
	if err != nil || len(routes) != 2 || routes[1] != "POST /v1/password/acquire" {
		t.Fatalf("routes %v, %v", routes, err)
	}
	for _, absent := range []string{"", "null"} {
		if routes, err := ParseCompanionRoutes(json.RawMessage(absent)); err != nil || routes != nil {
			t.Fatalf("absent %q: %v %v", absent, routes, err)
		}
	}
	tooMany := `{"routes":[`
	for i := 0; i <= MaxCompanionRoutes; i++ {
		if i > 0 {
			tooMany += ","
		}
		tooMany += `"POST /r` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `"`
	}
	tooMany += `]}`
	for _, bad := range []string{`{}`, `[]`, `"x"`, `{"routes":[]}`, `{"routes":null}`, `{"routes":["POST /a","POST /a"]}`, `{"routes":["DELETE /a"]}`, `{"routes":["POST /a?b"]}`, `{"routes":["POST /a"],"origin":"https://evil.example"}`, tooMany} {
		if routes, err := ParseCompanionRoutes(json.RawMessage(bad)); err == nil || routes != nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestHTTPSOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://passwords.example.test/mcp":      "https://passwords.example.test",
		"https://Passwords.Example.test:8443/mcp": "https://passwords.example.test:8443",
		"http://passwords.example.test/mcp":       "",
		"https://user@passwords.example.test/mcp": "",
		"https:///mcp": "",
		"not a url":    "",
	} {
		if got := HTTPSOrigin(raw); got != want {
			t.Errorf("HTTPSOrigin(%q) = %q, want %q", raw, got, want)
		}
	}
}
