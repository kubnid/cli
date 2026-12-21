// Command kubnid is the command line of the kubnid platform (spec kubnid-access, lot 5).
package main

import (
	"os"

	"github.com/kubnid/cli/internal/cli"
)

// version is set at release time (-ldflags "-X main.version=1.2.3").
var version = "dev"

func main() {
	os.Exit(cli.Main(os.Args[1:], version))
}
