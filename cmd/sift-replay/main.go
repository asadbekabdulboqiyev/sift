// Command sift-replay is the standalone traffic-replay binary. The
// implementation lives in internal/subcmd/replaycmd so `Sift replay` runs the
// exact same code in-process; this wrapper keeps the binary and its flags
// unchanged for existing scripts and Dockerfiles.
package main

import (
	"os"

	"github.com/asadbekabdulboqiyev/sift/internal/subcmd/replaycmd"
)

func main() {
	replaycmd.Run(os.Args[1:])
}
