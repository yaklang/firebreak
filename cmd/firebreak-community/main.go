// Command firebreak-community serves the single-site Edge and its local web console.
package main

import (
	"fmt"
	"os"

	"github.com/yaklang/firebreak/edge"
	frontend "github.com/yaklang/firebreak/firebreak-frontend"
	"github.com/yaklang/firebreak/internal/community"
)

func main() {
	ui, err := frontend.Handler()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	edge.Main(community.Console{Handler: ui})
}
