// Command fixture-stdio runs the MCP fixture server over stdio for Ilekun's
// protocol tests.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fixture"
)

func main() {
	era := flag.String("era", "modern", "protocol era: modern or legacy")
	name := flag.String("name", "", "serverInfo name")
	flag.Parse()
	if *era != "modern" && *era != "legacy" {
		fmt.Fprintln(os.Stderr, "fixture-stdio: -era must be modern or legacy")
		os.Exit(2)
	}
	fmt.Fprintf(os.Stderr, "fixture-stdio: serving %s era\n", *era)
	s := fixture.New(fixture.Options{Era: *era, Name: *name})
	if err := s.ServeStdio(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "fixture-stdio:", err)
		os.Exit(1)
	}
}
