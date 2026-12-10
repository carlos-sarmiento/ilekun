package httpserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/ui"
)

func TestOpenAPIDocumentIsPublic(t *testing.T) {
	h := Handler(Options{MCP: tag("mcp"), GrantsValidate: tag("validate"), GrantsRevocations: tag("revocations"), UI: tag("ui")})
	get := do(h, "GET", OpenAPIPath, nil)
	if get.Code != http.StatusOK || get.Header().Get("Content-Type") != "application/json" || get.Header().Get("X-Route") != "" {
		t.Fatalf("GET: %d, content type %q, route %q", get.Code, get.Header().Get("Content-Type"), get.Header().Get("X-Route"))
	}
	if !bytes.Equal(get.Body.Bytes(), openAPIDocument) {
		t.Fatal("GET did not serve the embedded document")
	}
	var doc struct {
		OpenAPI string `json:"openapi"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &doc); err != nil || !strings.HasPrefix(doc.OpenAPI, "3.") {
		t.Fatalf("openapi %q, err %v", doc.OpenAPI, err)
	}
	head := do(h, "HEAD", OpenAPIPath, nil)
	if head.Code != http.StatusOK || head.Header().Get("Content-Type") != "application/json" || head.Body.Len() != 0 {
		t.Fatalf("HEAD: %d, %d body bytes", head.Code, head.Body.Len())
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if rec := do(h, method, OpenAPIPath, nil); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("X-Route") != "" {
			t.Errorf("%s: %d, route %q", method, rec.Code, rec.Header().Get("X-Route"))
		}
	}
	// Neighbouring paths, including the old ad-hoc ones, still go to the
	// authenticated UI.
	for _, path := range []string{OpenAPIPath + "/", "/.well-known/openapi.jsonx", "/.well-known/openapi", "/.well-known/", "/openapi.json", "/api/openapi.json", "/docs"} {
		if rec := do(h, "GET", path, nil); rec.Header().Get("X-Route") != "ui" {
			t.Errorf("GET %s: route %q, want ui", path, rec.Header().Get("X-Route"))
		}
	}
}

// Routes matches what Handler actually dispatches.
func TestRoutesAreDispatched(t *testing.T) {
	h := Handler(Options{MCP: tag("mcp"), GrantsValidate: tag("validate"), GrantsRevocations: tag("revocations"), UI: tag("ui")})
	for _, route := range Routes {
		method, path, _ := strings.Cut(route, " ")
		rec := do(h, method, strings.Replace(path, "{profile}", "nightly-jobs", 1), nil)
		if rec.Header().Get("X-Route") == "ui" || rec.Code == http.StatusMethodNotAllowed {
			t.Errorf("%s: %d, route %q", route, rec.Code, rec.Header().Get("X-Route"))
		}
	}
}

// openAPIRoute turns a ServeMux pattern into the document's method and path.
func openAPIRoute(pattern string) string {
	method, path, _ := strings.Cut(pattern, " ")
	switch {
	case path == "/{$}":
		path = "/"
	case strings.HasSuffix(path, "/"):
		path += "{path}"
	}
	return strings.ToLower(method) + " " + path
}

// Every route Ilekun serves, including each UI route, appears in the
// OpenAPI document, and the document lists nothing else.
func TestOpenAPIDocumentCoversRoutes(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(OpenAPIDocument(), &doc); err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for path, ops := range doc.Paths {
		for method := range ops {
			documented[method+" "+path] = true
		}
	}
	served := map[string]bool{}
	for _, pattern := range append(append([]string{}, Routes...), ui.Patterns()...) {
		route := openAPIRoute(pattern)
		served[route] = true
		if !documented[route] {
			t.Errorf("route %s is missing from openapi.json", pattern)
		}
	}
	for route := range documented {
		if !served[route] {
			t.Errorf("openapi.json documents %s, which is not served", route)
		}
	}
}
