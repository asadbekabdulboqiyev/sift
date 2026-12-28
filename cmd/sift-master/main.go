// Command sift-master is the standalone distributed-master binary. The
// implementation lives in internal/subcmd/mastercmd so `Sift master` runs the
// exact same code in-process; this wrapper keeps the binary and its flags
// unchanged for existing scripts and Dockerfiles.
package main

import (
	"os"

	"github.com/asadbekabdulboqiyev/sift/internal/subcmd/mastercmd"
)

func main() {
	mastercmd.Run(os.Args[1:])
}
