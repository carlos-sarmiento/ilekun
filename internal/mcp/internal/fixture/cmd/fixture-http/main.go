// Command fixture-http serves the MCP fixture server over Streamable HTTP
// for Ilekun's browser tests. With -require-header it answers 401 to any
// request without that header, like a Nebartva-aware server does to a
// request without an attestation. With -list-grant it also answers 403 to
// the list methods, like a Nebartva-aware server whose listing needs a
// grant of that capability.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fixture"
)

var listMethods = map[string]bool{"tools/list": true, "prompts/list": true, "resources/list": true, "resources/templates/list": true}

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	era := flag.String("era", "modern", "protocol era: modern or legacy")
	name := flag.String("name", "", "serverInfo name")
	require := flag.String("require-header", "", "answer 401 to requests without this header")
	listGrant := flag.String("list-grant", "", "answer 403 to list methods, naming this capability")
	flag.Parse()
	if *era != "modern" && *era != "legacy" {
		fmt.Fprintln(os.Stderr, "fixture-http: -era must be modern or legacy")
		os.Exit(2)
	}
	s := fixture.New(fixture.Options{Era: *era, Name: *name})
	var h http.Handler = s.Handler()
	if *listGrant != "" {
		inner := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			r.Body = io.NopCloser(bytes.NewReader(body))
			var m struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &m) == nil && listMethods[m.Method] {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"detail": "Nebartva grant required: " + *listGrant})
				return
			}
			inner.ServeHTTP(w, r)
		})
	}
	if *require != "" {
		inner := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(*require) == "" {
				w.Header().Set("WWW-Authenticate", `Nebartva realm="fixture"`)
				http.Error(w, "missing "+*require, http.StatusUnauthorized)
				return
			}
			inner.ServeHTTP(w, r)
		})
	}
	fmt.Fprintf(os.Stderr, "fixture-http: serving %s era on %s\n", *era, *addr)
	if err := http.ListenAndServe(*addr, h); err != nil {
		fmt.Fprintln(os.Stderr, "fixture-http:", err)
		os.Exit(1)
	}
}
