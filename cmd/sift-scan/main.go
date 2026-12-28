// Command sift-scan is the standalone security-scanner binary. The
// implementation lives in internal/subcmd/scancmd so `Sift scan` runs the
// exact same code in-process; this wrapper keeps the binary and its flags
// unchanged for existing scripts and Dockerfiles.
package main

import (
	"os"

	"github.com/asadbekabdulboqiyev/sift/internal/subcmd/scancmd"
)

func main() {
	scancmd.Run(os.Args[1:])
}
