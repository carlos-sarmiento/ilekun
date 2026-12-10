//go:build e2e

// Command e2e-stdio is the stdio fixture MCP server of the end-to-end
// tests. It writes its process ID to $E2E_PID_FILE, so a test can kill it
// and watch Ilekun restart it, and reports $E2E_STDIO_TOKEN's presence so a
// test can see credentials injected into its environment.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type echoIn struct {
	Message string `json:"message"`
}

type noteIn struct {
	Note string `json:"note"`
}

func text(s string) *sdk.CallToolResult {
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: s}}}
}

func main() {
	if path := os.Getenv("E2E_PID_FILE"); path != "" {
		if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			log.Fatal(err)
		}
	}
	pid := os.Getpid()
	server := sdk.NewServer(&sdk.Implementation{Name: "fixture-stdio", Version: "1"}, nil)
	sdk.AddTool(server, &sdk.Tool{Name: "echo", Description: "Echo a message.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true}},
		func(_ context.Context, _ *sdk.CallToolRequest, in echoIn) (*sdk.CallToolResult, any, error) {
			return text(fmt.Sprintf("stdio:%s:pid=%d", in.Message, pid)), nil, nil
		})
	destructive := true
	sdk.AddTool(server, &sdk.Tool{Name: "write_note", Description: "Store a note.", Annotations: &sdk.ToolAnnotations{DestructiveHint: &destructive}},
		func(_ context.Context, _ *sdk.CallToolRequest, in noteIn) (*sdk.CallToolResult, any, error) {
			return text("stdio:noted:" + in.Note), nil, nil
		})
	fmt.Fprintf(os.Stderr, "e2e-stdio started pid=%d\n", pid)
	if err := server.Run(context.Background(), &sdk.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
