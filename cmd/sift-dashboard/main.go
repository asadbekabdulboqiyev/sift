// Command sift-dashboard is the standalone web-dashboard binary. The
// implementation lives in internal/subcmd/dashboardcmd so `Sift dashboard`
// runs the exact same code in-process; this wrapper keeps the binary and its
// flags unchanged for existing scripts and Dockerfiles.
package main

import (
	"os"

	"github.com/asadbekabdulboqiyev/sift/internal/subcmd/dashboardcmd"
)

func main() {
	dashboardcmd.Run(os.Args[1:])
}
