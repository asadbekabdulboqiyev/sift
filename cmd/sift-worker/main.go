// Command sift-worker is the standalone distributed-worker binary. The
// implementation lives in internal/subcmd/workercmd so `Sift worker` runs the
// exact same code in-process; this wrapper keeps the binary and its flags
// unchanged for existing scripts and Dockerfiles.
package main

import (
	"os"

	"github.com/asadbekabdulboqiyev/sift/internal/subcmd/workercmd"
)

func main() {
	workercmd.Run(os.Args[1:])
}
