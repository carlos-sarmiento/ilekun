package stubengine

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

func TestHandlerReturns503JSONRPC(t *testing.T) {
	e, err := New(core.EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	e.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	var msg struct {
		JSONRPC string `json:"jsonrpc"`
		Error   struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if rec.Code != 503 || json.Unmarshal(rec.Body.Bytes(), &msg) != nil || msg.JSONRPC != "2.0" || msg.Error.Code != -32603 {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	if _, err := e.CheckHealth(t.Context(), "x"); err == nil {
		t.Fatal("CheckHealth succeeded")
	}
	if _, ok := e.ToolListing("x"); ok {
		t.Fatal("ToolListing found a listing")
	}
	if e.Health() != nil || e.Close() != nil {
		t.Fatal("unexpected health or close")
	}
}
