// Command hello is a minimal open MCP server for the Ilekun quick start.
//
// It speaks the 2025-11-25 Streamable HTTP transport without sessions or
// streams: every POST gets one JSON answer. It has one tool, "greet".
// It is an example, not a production server.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
)

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

const greetTool = `{"name":"greet","description":"Say hello to someone.","inputSchema":{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]},"annotations":{"readOnlyHint":true}}`

func handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		// No GET notification stream; Ilekun copes with 405.
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if req.ID == nil { // a notification
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var result any
	switch req.Method {
	case "initialize":
		result = map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "hello", "version": "1.0.0"},
		}
	case "ping":
		result = map[string]any{}
	case "tools/list":
		result = map[string]any{"tools": []json.RawMessage{json.RawMessage(greetTool)}}
	case "tools/call":
		var p struct {
			Name      string `json:"name"`
			Arguments struct {
				Name string `json:"name"`
			} `json:"arguments"`
		}
		json.Unmarshal(req.Params, &p)
		if p.Name != "greet" {
			reply(w, req.ID, nil, map[string]any{"code": -32602, "message": "unknown tool " + p.Name})
			return
		}
		text := "Hello, " + p.Arguments.Name + "!"
		result = map[string]any{"content": []map[string]string{{"type": "text", "text": text}}}
	default:
		// Includes server/discover, so Ilekun treats this server as legacy.
		reply(w, req.ID, nil, map[string]any{"code": -32601, "message": "Method not found: " + req.Method})
		return
	}
	reply(w, req.ID, result, nil)
}

func reply(w http.ResponseWriter, id json.RawMessage, result, rpcErr any) {
	msg := map[string]any{"jsonrpc": "2.0", "id": id}
	if rpcErr != nil {
		msg["error"] = rpcErr
	} else {
		msg["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(msg)
}

func main() {
	addr := os.Getenv("HELLO_ADDR")
	if addr == "" {
		addr = "127.0.0.1:9000"
	}
	http.HandleFunc("/mcp", handle)
	log.Printf("hello MCP server on http://%s/mcp", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}
